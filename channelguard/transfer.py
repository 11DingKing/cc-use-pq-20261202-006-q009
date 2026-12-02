"""对品牌发货与门店收箱执行确定的持有权转换。"""

from . import identity, inventory, journal, policy
from .types import conflict, forbidden, ident, identifier_list, integer, missing, object_fields

WINDOW = 3 * 86_400


def read(db, code):
    row = db.execute("SELECT * FROM transfers WHERE code=?", (ident(code, "调拨单"),)).fetchone()
    if not row:
        missing()
    return row


def selected(db, code):
    return db.execute("SELECT unit,locked_revision FROM transfer_units WHERE transfer=? ORDER BY unit",
                      (code,)).fetchall()


def describe(db, move, now):
    state = move["state"]
    if state == "offered" and now >= move["expires"]:
        state = "expired"
    return {field: move[field] for field in
            ("code", "lot", "source", "destination", "created", "expires", "reason", "recipient")} | {
        "state": state, "units": [item["unit"] for item in selected(db, move["code"])],
    }


def offer(db, now, who, data):
    object_fields(data, ("transfer", "lot", "destination", "units"), ("expires",))
    policy.require_issuer(db, now, who)
    batch = inventory.lot(db, data["lot"])
    if batch["brand"] != who.org:
        forbidden()
    if batch["held"] is not None:
        conflict("lot_held", "该批次已暂停")
    dest = ident(data["destination"], "收货门店")
    allowed = policy.eligible(db, now, dest, batch["product"])
    org = identity.org(db, dest)
    issuer = identity.lookup(db, who.code)
    expiry = integer(data.get("expires", min(now + WINDOW, allowed["expires"])),
                     "调拨期限", lower=now + 1, upper=min(now + WINDOW, allowed["expires"]))
    code = ident(data["transfer"], "调拨单")
    ids = identifier_list(data["units"], maximum=80)
    if db.execute("SELECT 1 FROM transfers WHERE code=?", (code,)).fetchone():
        conflict("transfer_duplicate", "此调拨单已登记")
    items = [inventory.unit(db, item) for item in ids]
    for item in items:
        if item["lot"] != batch["code"] or item["holder"] != who.org or item["state"] != "available":
            conflict("unit_unavailable", "调拨只能锁定品牌持有的可用同批货品")
    db.execute(
        """INSERT INTO transfers(code,lot,source,destination,brand,originator,origin_epoch,origin_org_epoch,
                                 destination_org_epoch,licence,created,expires,state)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'offered')""",
        (code, batch["code"], who.org, dest, who.org, who.code, issuer["epoch"], issuer["org_epoch"],
         org["epoch"], allowed["code"], now, expiry),
    )
    for row in items:
        version = row["revision"] + 1
        db.execute("UPDATE units SET state='locked',transfer=?,revision=? WHERE code=?",
                   (code, version, row["code"]))
        db.execute("INSERT INTO transfer_units VALUES(?,?,?)", (code, row["code"], version))
    journal.add(db, now, "transfer_offered", who.code, code, audiences=(who.org, dest),
                details={"count": len(items), "lot": batch["code"]})
    return describe(db, read(db, code), now)


def check_live(db, now, move):
    if move["state"] != "offered":
        conflict("transfer_closed", "调拨单已经结束")
    if not move["created"] <= now < move["expires"]:
        conflict("transfer_expired", "调拨已到期")
    issuer = identity.lookup(db, move["originator"])
    if (not identity.live(issuer) or issuer["epoch"] != move["origin_epoch"]
            or issuer["org_epoch"] != move["origin_org_epoch"]):
        conflict("origin_changed", "签发时的品牌身份已变化")
    destination = identity.org(db, move["destination"])
    if destination["epoch"] != move["destination_org_epoch"]:
        conflict("destination_changed", "收货机构已重新登记")
    batch = inventory.lot(db, move["lot"])
    if batch["held"] is not None:
        conflict("lot_held", "该批次已暂停")
    policy.eligible(db, now, move["destination"], batch["product"], specific=move["licence"])


def receipt(db, now, who, data):
    object_fields(data, ("transfer", "received"))
    row = read(db, data["transfer"])
    if who.role != "manager" or who.org != row["destination"]:
        forbidden()
    identity.recent(db, now, who)
    check_live(db, now, row)
    ids = sorted(identifier_list(data["received"], maximum=80))
    expected = selected(db, row["code"])
    if ids != [thing["unit"] for thing in expected]:
        conflict("manifest_mismatch", "实收编号与整箱调拨清单不一致")
    for reference in expected:
        item = inventory.unit(db, reference["unit"])
        if (item["state"] != "locked" or item["transfer"] != row["code"] or item["holder"] != row["source"]
                or item["revision"] != reference["locked_revision"]):
            conflict("reservation_changed", "调拨货品的预留已变")
    for code in ids:
        db.execute(
            "UPDATE units SET state='available',holder=?,revision=revision+1,transfer=NULL WHERE code=?",
            (row["destination"], code),
        )
    db.execute(
        "UPDATE transfers SET state='received',recipient=?,closed=? WHERE code=?",
        (who.code, now, row["code"]),
    )
    journal.add(db, now, "transfer_received", who.code, row["code"],
                audiences=(row["source"], row["destination"]), details={"count": len(ids), "lot": row["lot"]})
    return describe(db, read(db, row["code"]), now)


def finish_canceled(db, now, row, actor, reason):
    if row["state"] != "offered":
        return False
    db.execute(
        """UPDATE units SET state='available',revision=revision+1,transfer=NULL
           WHERE transfer=? AND state='locked'""",
        (row["code"],),
    )
    db.execute("UPDATE transfers SET state='canceled',reason=?,closed=? WHERE code=?",
               (reason, now, row["code"]))
    journal.add(db, now, "transfer_canceled", actor, row["code"],
                audiences=(row["source"], row["destination"]), details={"reason": reason, "lot": row["lot"]})
    return True


def cancel(db, now, who, data):
    object_fields(data, ("transfer",))
    row = read(db, data["transfer"])
    if (who.role != "issuer" or who.org != row["source"]) and (
            who.role != "manager" or who.org != row["destination"]):
        forbidden()
    identity.recent(db, now, who)
    if row["state"] == "received":
        conflict("transfer_closed", "已经收货的调拨单不能撤销")
    reason = "brand_canceled" if who.org == row["source"] else "store_declined"
    finish_canceled(db, now, row, who.code, reason)
    return describe(db, read(db, row["code"]), now)


def cancel_selected(db, now, condition, values, actor, reason):
    rows = db.execute(
        f"SELECT * FROM transfers WHERE state='offered' AND ({condition}) ORDER BY code", values,
    ).fetchall()
    return [row["code"] for row in rows if finish_canceled(db, now, row, actor, reason)]
