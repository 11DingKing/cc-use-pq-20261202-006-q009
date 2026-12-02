"""汇总待签收与被暂停且仍实际占用的货品。"""

from . import inventory, policy
from .types import forbidden, ident, integer, object_fields, selection

THREE_DAYS = 3 * 86_400


def stalled_stock(db, now, who, data):
    object_fields(data, optional=("after", "limit", "product", "reason"))
    if who.role not in {"manager", "auditor", "issuer"}:
        forbidden()
    wanted = selection(
        data["reason"], {"product_disabled", "lot_held", "org_unavailable", "no_licence"}, "暂停原因",
    ) if "reason" in data else None
    marker = ident(data["after"], "游标") if "after" in data else ""
    size = integer(data.get("limit", 40), "页长", lower=1, upper=80)
    label = "l.brand" if who.kind == "brand" else "u.holder"
    wanted_product = ""
    args = [who.org, marker]
    if "product" in data:
        wanted_product = "AND l.product=?"
        args.append(ident(data["product"], "商品"))
    rows = db.execute(
        f"""SELECT u.*,l.brand,l.product,l.held,p.active AS product_active,h.active AS holder_active,
                  b.active AS brand_active
           FROM units u JOIN lots l ON l.code=u.lot JOIN products p ON p.code=l.product
           JOIN organisations h ON h.code=u.holder JOIN organisations b ON b.code=l.brand
           WHERE {label}=? AND u.code>? AND u.state IN ('available','returning') {wanted_product}
           ORDER BY u.code LIMIT ?""",
        (*args, size + 1),
    ).fetchall()
    items = []
    for row in rows[:size]:
        reason = hold_reason(db, now, row)
        if reason is None or (wanted and reason != wanted):
            continue
        answer = inventory.details(row, show_holder=who.kind == "brand") | {"reason": reason}
        items.append(answer)
    return {"scanned": min(size, len(rows)), "items": items,
            "next_after": rows[size - 1]["code"] if len(rows) > size else None}


def hold_reason(db, now, row):
    if row["held"] is not None:
        return "lot_held"
    if not row["product_active"]:
        return "product_disabled"
    if not row["holder_active"] or not row["brand_active"]:
        return "org_unavailable"
    if row["holder"] != row["brand"]:
        result = db.execute(
            """SELECT 1 FROM licences WHERE product=? AND store=? AND revoked IS NULL
               AND start<=? AND expires>?""",
            (row["product"], row["holder"], now, now),
        ).fetchone()
        if not result:
            return "no_licence"
    return None


def expiring(db, now, who, data):
    object_fields(data, optional=("before", "after", "limit"))
    if who.role not in {"issuer", "manager", "auditor"}:
        forbidden()
    cutoff = integer(data.get("before", now + THREE_DAYS), "截至", lower=now + 1,
                     upper=now + 31 * 86_400)
    marker = ident(data["after"], "游标") if "after" in data else ""
    size = integer(data.get("limit", 30), "页长", lower=1, upper=80)
    rows = db.execute(
        """SELECT * FROM licences WHERE (brand=? OR store=?) AND code>?
           AND revoked IS NULL AND expires>? AND expires<=? ORDER BY code LIMIT ?""",
        (who.org, who.org, marker, now, cutoff, size + 1),
    ).fetchall()
    items = []
    for record in rows[:size]:
        row = policy.describe(record, now)
        row["at_risk_units"] = db.execute(
            """SELECT count(*) FROM units u JOIN lots l ON u.lot=l.code
               WHERE u.holder=? AND l.product=? AND u.state='available'""",
            (record["store"], record["product"]),
        ).fetchone()[0]
        row["pending_boxes"] = db.execute(
            "SELECT count(*) FROM transfers WHERE licence=? AND state='offered' AND expires>?",
            (record["code"], now),
        ).fetchone()[0]
        items.append(row)
    return {"items": items, "next_after": rows[size - 1]["code"] if len(rows) > size else None}
