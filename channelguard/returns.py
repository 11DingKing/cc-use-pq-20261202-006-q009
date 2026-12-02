"""门店退回尚未使用的专供品，实际收货前保留原归属。"""

from . import identity, inventory, journal, policy
from .types import bool_value, conflict, forbidden, ident, identifier_list, integer, missing, object_fields, selection

PERIOD = 5 * 86_400
REASONS = {"surplus", "lot_held", "licence_ended", "packaging_check"}


def read(db, code):
    row = db.execute("SELECT * FROM returns WHERE code=?", (ident(code, "退回单"),)).fetchone()
    if row is None:
        missing()
    return row


def line_items(db, code):
    return db.execute("SELECT * FROM return_units WHERE return_id=? ORDER BY unit", (code,)).fetchall()


def describe(db, now, row):
    keys = ("code", "brand", "store", "lot", "created", "expires", "reason", "closed", "closure")
    state = "expired" if row["state"] == "requested" and now >= row["expires"] else row["state"]
    return {key: row[key] for key in keys} | {
        "state": state, "units": [item["unit"] for item in line_items(db, row["code"])],
    }


def request(db, now, who, data):
    object_fields(data, ("return", "lot", "units", "reason"), ("expires",))
    if who.role != "manager" or who.kind != "store":
        forbidden()
    identity.recent(db, now, who)
    reason = selection(data["reason"], REASONS, "退回原因")
    code = ident(data["return"], "退回单")
    batch = inventory.lot(db, data["lot"])
    dest = identity.org(db, batch["brand"])
    source = identity.lookup(db, who.code)
    expiry = integer(data.get("expires", now + PERIOD), "退回截止", lower=now + 1, upper=now + PERIOD)
    if db.execute("SELECT 1 FROM returns WHERE code=?", (code,)).fetchone():
        conflict("return_duplicate", "退回编号已使用")
    items = [inventory.unit(db, item) for item in identifier_list(data["units"], maximum=80)]
    for row in items:
        if row["lot"] != batch["code"] or row["holder"] != who.org or row["state"] != "available":
            conflict("not_returnable", "仅可退回当前门店持有的同批未使用货品")
    db.execute(
        """INSERT INTO returns(code,brand,store,lot,requester,member_epoch,store_epoch,
                                brand_epoch,created,expires,state,reason)
           VALUES(?,?,?,?,?,?,?,?,?,?,'requested',?)""",
        (code, dest["code"], who.org, batch["code"], who.code, source["epoch"], source["org_epoch"],
         dest["epoch"], now, expiry, reason),
    )
    for row in items:
        version = row["revision"] + 1
        db.execute("UPDATE units SET state='returning',return_id=?,revision=? WHERE code=?",
                   (code, version, row["code"]))
        db.execute("INSERT INTO return_units VALUES(?,?,?)", (code, row["code"], version))
    journal.add(db, now, "return_requested", who.code, code, audiences=(dest["code"], who.org),
                details={"lot": batch["code"], "reason": reason, "count": len(items)})
    return describe(db, now, read(db, code))


def accept(db, now, who, data):
    object_fields(data, ("return", "received"))
    policy.require_issuer(db, now, who)
    row = read(db, data["return"])
    if row["brand"] != who.org:
        forbidden()
    if row["state"] != "requested":
        conflict("return_closed", "退回已经结束")
    if not row["created"] <= now < row["expires"]:
        conflict("return_expired", "退回已过期")
    origin = identity.lookup(db, row["requester"])
    dest = identity.org(db, who.org)
    if (not identity.live(origin) or origin["epoch"] != row["member_epoch"] or origin["org_epoch"] != row["store_epoch"]
            or dest["epoch"] != row["brand_epoch"]):
        conflict("return_identity_changed", "发起退回的身份与登记版本不再有效")
    manifest = line_items(db, row["code"])
    exact = sorted(identifier_list(data["received"], maximum=80))
    if exact != [item["unit"] for item in manifest]:
        conflict("manifest_mismatch", "实收货品与整箱退回清单不符")
    for item in manifest:
        unit = inventory.unit(db, item["unit"])
        if (unit["state"] != "returning" or unit["return_id"] != row["code"] or unit["holder"] != row["store"]
                or unit["lot"] != row["lot"] or unit["revision"] != item["revision"]):
            conflict("return_reservation", "退回库存预留已经变化")
    for unit_code in exact:
        db.execute(
            """UPDATE units SET holder=?,return_id=NULL,state='available',revision=revision+1
               WHERE code=? AND state='returning'""",
            (who.org, unit_code),
        )
    db.execute("UPDATE returns SET state='received',closed=?,recipient=? WHERE code=?", (now, who.code, row["code"]))
    journal.add(db, now, "return_received", who.code, row["code"], audiences=(who.org, row["store"]),
                details={"count": len(exact), "lot": row["lot"]})
    return describe(db, now, read(db, row["code"]))


def cancel_row(db, now, row, actor, reason):
    if row["state"] != "requested":
        return False
    db.execute(
        """UPDATE units SET state='available',return_id=NULL,revision=revision+1
           WHERE state='returning' AND return_id=?""",
        (row["code"],),
    )
    db.execute("UPDATE returns SET state='canceled',closed=?,closure=? WHERE code=?", (now, reason, row["code"]))
    journal.add(db, now, "return_canceled", actor, row["code"], audiences=(row["brand"], row["store"]),
                details={"reason": reason, "lot": row["lot"]})
    return True


def cancel(db, now, who, data):
    object_fields(data, ("return",))
    row = read(db, data["return"])
    if not ((who.role == "manager" and who.org == row["store"]) or
            (who.role == "issuer" and who.org == row["brand"])):
        forbidden()
    identity.recent(db, now, who)
    if row["state"] == "received":
        conflict("return_closed", "已签收的退回不能撤销")
    cancel_row(db, now, row, who.code, "initiator_recalled" if who.org == row["store"] else "brand_declined")
    return describe(db, now, read(db, row["code"]))


def cancel_selected(db, now, condition, values, reason):
    rows = db.execute(
        f"SELECT * FROM returns WHERE state='requested' AND ({condition}) ORDER BY code", values,
    ).fetchall()
    return [row["code"] for row in rows if cancel_row(db, now, row, "registry", reason)]


def one(db, now, who, data):
    object_fields(data, ("return",))
    row = read(db, data["return"])
    if who.role == "clerk" or who.org not in (row["brand"], row["store"]):
        missing()
    return describe(db, now, row)


def listing(db, now, who, data):
    object_fields(data, optional=("after", "limit", "open_only"))
    if who.role == "clerk":
        forbidden()
    after = ident(data["after"], "游标") if "after" in data else ""
    maximum = integer(data.get("limit", 40), "页长", lower=1, upper=80)
    open_only = bool_value(data.get("open_only", False))
    rows = db.execute(
        """SELECT * FROM returns WHERE (brand=? OR store=?) AND code>?
           AND (?=0 OR (state='requested' AND expires>?)) ORDER BY code LIMIT ?""",
        (who.org, who.org, after, int(open_only), now, maximum + 1),
    ).fetchall()
    return {"items": [describe(db, now, row) for row in rows[:maximum]],
            "next_after": rows[maximum - 1]["code"] if len(rows) > maximum else None}
