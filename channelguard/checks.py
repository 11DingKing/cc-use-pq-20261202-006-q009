"""按操作员、经营范围和实际持有权消耗单个验真标识。"""

import hashlib
import hmac
import json

from . import identity, inventory, journal, policy
from .types import (
    CHANNELS, Error, canonical, conflict, digest_field, forbidden, ident, integer, missing,
    object_fields, selection, SEQUENCE_MAX,
)

DOMAIN = b"channelguard/use-receipt/v1\0"


def seal(key, body):
    return hmac.digest(key, DOMAIN + canonical(body).encode(), hashlib.sha256).hex()


def claimable(db, now, who, unit, channel):
    if channel == "online":
        return "channel_forbidden", None
    if unit is None:
        return "label_unavailable", None
    if unit["holder"] != who.org:
        return "label_unavailable", None
    if unit["held"] is not None:
        return "lot_held", None
    if unit["state"] == "used":
        return "already_used", None
    if unit["state"] != "available":
        return "stock_unavailable", None
    try:
        licence = policy.eligible(db, now, who.org, unit["product"])
    except Error as issue:
        if issue.status != 409:
            raise
        return issue.kind, None
    return None, licence


def prepare(db, now, who, data):
    object_fields(data, ("tag", "channel"))
    if who.kind != "store" or who.role not in {"manager", "clerk"}:
        forbidden()
    identity.recent(db, now, who)
    channel = selection(data["channel"], CHANNELS, "经营渠道")
    unit = inventory.by_tag(db, data["tag"])
    reason, licence = claimable(db, now, who, unit, channel)
    return reason, licence, unit


def preview(db, now, who, data):
    reason, licence, unit = prepare(db, now, who, data)
    if reason:
        return {"eligible": False, "reason": reason}
    return {"eligible": True, "product": unit["product"], "lot": unit["lot"], "licence": licence["code"]}


def use(db, now, who, data, key):
    reason, licence, unit = prepare(db, now, who, data)
    if reason:
        # 失败只向经办门店记录，不给其他门店泄露标签实况。
        journal.add(db, now, "use_declined", who.code, who.org, audiences=(who.org,),
                    details={"reason": reason})
        return {"accepted": False, "reason": reason}
    version = unit["revision"] + 1
    body = {
        "format": 1, "unit": unit["code"], "lot": unit["lot"], "product": unit["product"],
        "brand": unit["brand"], "store": who.org, "operator": who.code, "licence": licence["code"],
        "used_at": now, "revision": version,
    }
    signed = seal(key, body)
    db.execute("UPDATE units SET state='used',used_at=?,revision=? WHERE code=?",
               (now, version, unit["code"]))
    seq = db.execute(
        """INSERT INTO checks(issuer,holder,unit,operator,product,licence,use_at,unit_revision,payload,seal)
           VALUES(?,?,?,?,?,?,?,?,?,?) RETURNING seq""",
        (unit["brand"], who.org, unit["code"], who.code, unit["product"], licence["code"], now, version,
         canonical(body), signed),
    ).fetchone()[0]
    journal.add(db, now, "unit_used", who.code, unit["code"], audiences=(who.org, unit["brand"]),
                details={"seq": seq, "product": unit["product"], "licence": licence["code"]})
    return {"accepted": True, "receipt": seq, "payload": body, "seal": signed}


def status(db, row):
    lot = inventory.unit(db, row["unit"])
    rule = policy.licence(db, row["licence"])
    if lot["held"] is not None:
        return "lot_now_held"
    if rule["revoked"] is not None:
        return "licence_now_revoked"
    return "retained"


def present(db, row):
    return {"receipt": row["seq"], "payload": json.loads(row["payload"]), "seal": row["seal"],
            "status": status(db, row)}


def allowed(who, row):
    if who.role == "clerk":
        return who.code == row["operator"]
    return who.org in (row["holder"], row["issuer"])


def view(db, now, who, data):
    object_fields(data, ("receipt",))
    number = integer(data["receipt"], "回执编号", lower=1, upper=SEQUENCE_MAX)
    row = db.execute("SELECT * FROM checks WHERE seq=?", (number,)).fetchone()
    if not row or not allowed(who, row):
        missing()
    return present(db, row)


def listing(db, now, who, data):
    object_fields(data, optional=("after", "limit", "product"))
    marker = integer(data.get("after", 0), "游标", upper=SEQUENCE_MAX)
    size = integer(data.get("limit", 30), "页长", lower=1, upper=80)
    expression = "operator=?" if who.role == "clerk" else "(holder=? OR issuer=?)"
    args = [who.code] if who.role == "clerk" else [who.org, who.org]
    args.append(marker)
    field = ""
    if "product" in data:
        field = "AND product=?"
        args.append(ident(data["product"], "商品"))
    rows = db.execute(
        f"SELECT * FROM checks WHERE {expression} AND seq>? {field} ORDER BY seq LIMIT ?",
        (*args, size + 1),
    ).fetchall()
    items = [present(db, row) for row in rows[:size]]
    return {"items": items, "next_after": items[-1]["receipt"] if len(rows) > size else None}


def verify(db, data, key):
    object_fields(data, ("payload", "seal"))
    fields = ("format", "unit", "lot", "product", "brand", "store", "operator", "licence", "used_at", "revision")
    body = data["payload"]
    object_fields(body, fields)
    code, given = ident(body["unit"], "货品单元"), digest_field(data["seal"])
    if not hmac.compare_digest(given, seal(key, body)):
        return {"valid": False, "reason": "seal"}
    row = db.execute("SELECT * FROM checks WHERE unit=?", (code,)).fetchone()
    if not row or row["payload"] != canonical(body) or row["seal"] != given:
        return {"valid": False, "reason": "not_registered"}
    return {"valid": True, "receipt": row["seq"], "status": status(db, row)}
