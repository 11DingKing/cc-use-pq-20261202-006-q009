"""生成单位验真标识，维护批次暂停和持有权事实。"""

import base64
import hmac

from . import identity, journal, policy
from .types import conflict, forbidden, ident, identifier_list, label, missing, object_fields, secret


def tag_for(key, code):
    output = hmac.digest(key, f"channelguard/unit/v1/{code}".encode("ascii"), "sha256")
    return base64.urlsafe_b64encode(output).rstrip(b"=").decode("ascii")


def lot(db, code):
    row = db.execute("SELECT * FROM lots WHERE code=?", (ident(code, "批次"),)).fetchone()
    if row is None:
        missing()
    return row


def unit(db, code):
    row = db.execute(
        """SELECT u.*,l.brand,l.product,l.held FROM units u JOIN lots l ON l.code=u.lot WHERE u.code=?""",
        (ident(code, "货品单元"),),
    ).fetchone()
    if row is None:
        missing()
    return row


def by_tag(db, text):
    if not secret(text):
        missing()
    return db.execute(
        """SELECT u.*,l.brand,l.product,l.held FROM units u JOIN lots l ON l.code=u.lot
           WHERE u.tag_hash=?""",
        (identity.digest_token(text),),
    ).fetchone()


def register(db, now, who, data, key):
    object_fields(data, ("lot", "product", "units"))
    policy.require_issuer(db, now, who)
    sku = policy.product(db, data["product"])
    if sku["brand"] != who.org:
        forbidden()
    code = ident(data["lot"], "批次")
    ids = sorted(identifier_list(data["units"], maximum=80))
    prior = db.execute("SELECT * FROM lots WHERE code=?", (code,)).fetchone()
    if prior:
        if prior["brand"] != who.org:
            forbidden()
        rows = db.execute("SELECT * FROM units WHERE lot=? ORDER BY code", (code,)).fetchall()
        if (prior["product"] != sku["code"] or prior["held"] is not None or [row["code"] for row in rows] != ids
                or any(row["holder"] != who.org or row["state"] != "available" or row["revision"] != 1 for row in rows)
                or not db.execute(
                    "SELECT 1 FROM activity WHERE actor=? AND subject=? AND name='lot_registered'", (who.code, code),
                ).fetchone()):
            conflict("lot_registered", "只能重取本人登记且从未转交的原批次标签")
        return export_tags(code, ids, key)
    for item in ids:
        if db.execute("SELECT 1 FROM units WHERE code=?", (item,)).fetchone():
            conflict("unit_duplicate", "存在已登记的货品单元")
    db.execute("INSERT INTO lots(code,product,brand,registered) VALUES(?,?,?,?)",
               (code, sku["code"], who.org, now))
    db.executemany(
        "INSERT INTO units(code,lot,tag_hash,holder,state) VALUES(?,?,?,?,'available')",
        ((item, code, identity.digest_token(tag_for(key, item)), who.org) for item in ids),
    )
    journal.add(db, now, "lot_registered", who.code, code, audiences=(who.org,),
                details={"product": sku["code"], "count": len(ids)})
    return export_tags(code, ids, key)


def export_tags(code, units, key):
    return {"lot": code, "labels": [{"unit": unit_code, "tag": tag_for(key, unit_code)} for unit_code in units]}


def hold(db, now, who, data):
    object_fields(data, ("lot", "reason"))
    policy.require_issuer(db, now, who)
    row = lot(db, data["lot"])
    if row["brand"] != who.org:
        forbidden()
    note = label(data["reason"], "暂停原因", 160)
    changed = row["held"] is None
    if changed:
        db.execute("UPDATE lots SET held=?,hold_reason=? WHERE code=?", (now, note, row["code"]))
        holders = [record[0] for record in db.execute("SELECT DISTINCT holder FROM units WHERE lot=?", (row["code"],))]
        journal.add(db, now, "lot_held", who.code, row["code"], audiences=(who.org, *holders),
                    details={"reason": note})
    return {"lot": row["code"], "held": True, "changed": changed}


def details(row, show_holder):
    response = {key: row[key] for key in ("code", "lot", "state", "revision", "product", "used_at")}
    if show_holder:
        response["holder"] = row["holder"]
    return response | {"lot_held": row["held"] is not None}
