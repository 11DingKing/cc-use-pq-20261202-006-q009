"""让参与机构导出经过核验的有界历史验用凭据。"""

import hashlib
import hmac
import json

from . import checks, identity, journal
from .types import canonical, digest_field, fail, forbidden, ident, integer, object_fields, SEQUENCE_MAX

DOMAIN = b"channelguard/receipt-export/v1\0"
MAX_COUNT = 150
BOUND = 31 * 86_400


def proof(key, bundle):
    return hmac.digest(key, DOMAIN + canonical(bundle).encode(), hashlib.sha256).hex()


def selection(data):
    object_fields(data, ("start", "end"), ("product",))
    start, end = integer(data["start"], "开始"), integer(data["end"], "结束")
    if not start < end <= start + BOUND:
        fail("invalid_range", "导出范围须在三十一天内")
    product = ident(data["product"], "商品") if "product" in data else None
    return start, end, product


def project(row):
    return {"receipt": row["seq"], "payload": json.loads(row["payload"]), "seal": row["seal"]}


def rows_in_scope(db, org, start, end, product, watermark):
    params = [org, org, start, end, watermark]
    rule = ""
    if product:
        rule = "AND product=?"
        params.append(product)
    return db.execute(
        f"""SELECT * FROM checks WHERE (issuer=? OR holder=?)
            AND use_at>=? AND use_at<? AND seq<=? {rule} ORDER BY seq LIMIT ?""",
        (*params, MAX_COUNT + 1),
    ).fetchall()


def make(db, now, who, data, key):
    if who.role != "auditor":
        forbidden()
    identity.recent(db, now, who)
    start, end, product = selection(data)
    tail = db.execute("SELECT COALESCE(max(seq),0) FROM checks").fetchone()[0]
    found = rows_in_scope(db, who.org, start, end, product, tail)
    if len(found) > MAX_COUNT:
        fail("export_count", "请缩小时间或商品范围", 422)
    body = {"version": 1, "organisation": who.org, "created": now,
            "selection": data, "watermark": tail, "receipts": [project(row) for row in found]}
    signature = proof(key, body)
    journal.add(db, now, "receipts_exported", who.code, who.org, audiences=(who.org,),
                details={"count": len(found), "start": start, "end": end})
    return {"bundle": body, "seal": signature}


def verify(db, data, key):
    object_fields(data, ("bundle", "seal"))
    bundle = data["bundle"]
    object_fields(bundle, ("version", "organisation", "created", "selection", "watermark", "receipts"))
    provided = digest_field(data["seal"])
    if not hmac.compare_digest(provided, proof(key, bundle)):
        return {"valid": False, "reason": "seal"}
    integer(bundle["version"], "格式", lower=1, upper=1)
    stamp = integer(bundle["created"], "生成时间")
    org = ident(bundle["organisation"], "机构")
    start, end, product = selection(bundle["selection"])
    limit = integer(bundle["watermark"], "水位", upper=SEQUENCE_MAX)
    items = bundle["receipts"]
    if not isinstance(items, list) or len(items) > MAX_COUNT:
        fail("export_count", "证据件的记录数量不正确")
    selected = [project(row) for row in rows_in_scope(db, org, start, end, product, limit)]
    if selected != items or (limit and not db.execute("SELECT 1 FROM checks WHERE seq=?", (limit,)).fetchone()):
        return {"valid": False, "reason": "records"}
    for row in items:
        if not checks.verify(db, {"payload": row["payload"], "seal": row["seal"]}, key)["valid"]:
            return {"valid": False, "reason": "nested_receipt"}
    return {"valid": True, "organisation": org, "created": stamp, "count": len(items), "watermark": limit}
