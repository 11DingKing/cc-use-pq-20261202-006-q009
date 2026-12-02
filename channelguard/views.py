"""按买卖机构和岗位隔离库存、收货及授权清单。"""

from . import inventory, policy, transfer
from .types import ident, integer, missing, object_fields, selection


def page(data, default=35):
    return (ident(data["after"], "游标") if "after" in data else "",
            integer(data.get("limit", default), "页长", lower=1, upper=80))


def result(rows, maximum, transform):
    return {"items": [transform(row) for row in rows[:maximum]],
            "next_after": rows[maximum - 1]["code"] if len(rows) > maximum else None}


def unit(db, now, who, data):
    object_fields(data, ("unit",))
    row = inventory.unit(db, data["unit"])
    if who.org != row["brand"] and (who.role == "clerk" or who.org != row["holder"]):
        missing()
    return inventory.details(row, show_holder=who.kind == "brand")


def stock(db, now, who, data):
    object_fields(data, optional=("after", "limit", "product", "state", "lot"))
    if who.role == "clerk":
        from .types import forbidden
        forbidden()
    cursor, size = page(data)
    conditions = ["u.code>?", "l.brand=?" if who.kind == "brand" else "u.holder=?"]
    args = [cursor, who.org]
    for key, column in (("product", "l.product"), ("lot", "u.lot")):
        if key in data:
            conditions.append(f"{column}=?")
            args.append(ident(data[key], key))
    if "state" in data:
        conditions.append("u.state=?")
        args.append(selection(data["state"], {"available", "locked", "used", "returning"}, "库存状态"))
    where = " AND ".join(conditions)
    rows = db.execute(
        f"""SELECT u.*,l.product,l.held FROM units u JOIN lots l ON u.lot=l.code WHERE {where}
            ORDER BY u.code LIMIT ?""",
        (*args, size + 1),
    ).fetchall()
    return result(rows, size, lambda row: inventory.details(row, show_holder=who.kind == "brand"))


def moves(db, now, who, data):
    object_fields(data, optional=("after", "limit", "state"))
    if who.role == "clerk":
        from .types import forbidden
        forbidden()
    cursor, size = page(data)
    where = ["(source=? OR destination=?)", "code>?"]
    args = [who.org, who.org, cursor]
    if "state" in data:
        state = selection(data["state"], {"offered", "received", "canceled", "expired"}, "调拨状态")
        if state in {"offered", "expired"}:
            operator = ">" if state == "offered" else "<="
            where.append(f"state='offered' AND expires{operator}?")
            args.append(now)
        else:
            where.append("state=?")
            args.append(state)
    conditions = " AND ".join(where)
    rows = db.execute(
        f"SELECT * FROM transfers WHERE {conditions} ORDER BY code LIMIT ?", (*args, size + 1),
    ).fetchall()
    return result(rows, size, lambda row: transfer.describe(db, row, now))


def transfer_detail(db, now, who, data):
    object_fields(data, ("transfer",))
    row = transfer.read(db, data["transfer"])
    if who.role == "clerk" or who.org not in (row["source"], row["destination"]):
        missing()
    return transfer.describe(db, row, now)


def licences(db, now, who, data):
    object_fields(data, optional=("after", "limit", "product"))
    if who.role == "clerk":
        from .types import forbidden
        forbidden()
    cursor, size = page(data)
    args = [who.org, who.org, cursor]
    query = ""
    if "product" in data:
        query = "AND product=?"
        args.append(ident(data["product"], "商品"))
    rows = db.execute(
        f"""SELECT * FROM licences WHERE (brand=? OR store=?) AND code>? {query}
            ORDER BY code LIMIT ?""",
        (*args, size + 1),
    ).fetchall()
    return result(rows, size, lambda row: policy.describe(row, now))


def timeline(db, now, who, data):
    object_fields(data, ("unit",), ("after", "limit"))
    from .journal import projection
    from .types import SEQUENCE_MAX, forbidden
    if who.role != "auditor":
        forbidden()
    row = inventory.unit(db, data["unit"])
    participated = db.execute(
        """SELECT 1 FROM transfer_units tu JOIN transfers t ON t.code=tu.transfer
           WHERE tu.unit=? AND (t.source=? OR t.destination=?) LIMIT 1""",
        (row["code"], who.org, who.org),
    ).fetchone()
    if who.org not in (row["brand"], row["holder"]) and not participated:
        missing()
    cursor = integer(data.get("after", 0), "游标", upper=SEQUENCE_MAX)
    size = integer(data.get("limit", 35), "页长", lower=1, upper=80)
    rows = db.execute(
        """SELECT a.* FROM activity a JOIN activity_access aa ON a.seq=aa.seq
           WHERE aa.org=? AND a.seq>? AND (
              (a.subject=? AND a.name='unit_used') OR
              (a.subject=? AND a.name IN ('lot_registered','lot_held')) OR
              (a.name IN ('transfer_offered','transfer_received','transfer_canceled') AND
               EXISTS(SELECT 1 FROM transfer_units WHERE unit=? AND transfer=a.subject)) OR
              (a.name IN ('return_requested','return_received','return_canceled') AND
               EXISTS(SELECT 1 FROM return_units WHERE unit=? AND return_id=a.subject))
           ) ORDER BY aa.seq LIMIT ?""",
        (who.org, cursor, row["code"], row["lot"], row["code"], row["code"], size + 1),
    ).fetchall()
    entries = [projection(record) for record in rows[:size]]
    return {"items": entries, "next_after": entries[-1]["seq"] if len(rows) > size else None}
