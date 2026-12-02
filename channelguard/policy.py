"""维护品牌对线下门店及具体商品的经营许可。"""

from . import identity, journal
from .types import conflict, forbidden, ident, interval, label, missing, object_fields

DAY = 86_400
MAX_PERIOD = 370 * DAY


def product(db, code, *, active=True):
    row = db.execute("SELECT * FROM products WHERE code=?", (ident(code, "商品"),)).fetchone()
    if not row:
        missing()
    if active and not row["active"]:
        conflict("product_disabled", "商品已经停止经营核验")
    return row


def require_issuer(db, now, who):
    if who.kind != "brand" or who.role != "issuer":
        forbidden()
    identity.recent(db, now, who)


def catalogue(db, now, who, data):
    object_fields(data, ("product", "name"))
    require_issuer(db, now, who)
    code = ident(data["product"], "商品")
    name = label(data["name"], "商品名称")
    if db.execute("SELECT 1 FROM products WHERE code=?", (code,)).fetchone():
        conflict("product_duplicate", "商品编号已登记")
    db.execute("INSERT INTO products(code,brand,name) VALUES(?,?,?)", (code, who.org, name))
    journal.add(db, now, "product_registered", who.code, code, audiences=(who.org,))
    return {"product": code, "brand": who.org, "name": name}


def licence(db, code):
    row = db.execute("SELECT * FROM licences WHERE code=?", (ident(code, "经营许可"),)).fetchone()
    if row is None:
        missing()
    return row


def eligible(db, now, store, product_code, *, specific=None):
    row = product(db, product_code)
    a, b = identity.org(db, row["brand"], active=False), identity.org(db, store, active=False)
    if not a["active"] or not b["active"] or b["kind"] != "store":
        conflict("org_unavailable", "品牌或门店当前没有经营资格")
    conditions = ""
    args = [store, product_code, now, now]
    if specific is not None:
        conditions = "AND code=?"
        args.append(specific)
    wanted = db.execute(
        f"""SELECT * FROM licences WHERE store=? AND product=? AND start<=? AND expires>?
            AND revoked IS NULL {conditions} ORDER BY start DESC,code LIMIT 1""",
        args,
    ).fetchone()
    if wanted is None:
        conflict("no_licence", "门店没有该商品的当前线下经营许可")
    return wanted


def issue(db, now, who, data):
    object_fields(data, ("licence", "store", "product", "start", "end"))
    require_issuer(db, now, who)
    scope = product(db, data["product"])
    store = identity.org(db, ident(data["store"], "门店"))
    if scope["brand"] != who.org or store["kind"] != "store":
        forbidden()
    code = ident(data["licence"], "经营许可")
    begin, end = interval(data, now, period=MAX_PERIOD)
    if db.execute("SELECT 1 FROM licences WHERE code=?", (code,)).fetchone():
        conflict("licence_duplicate", "经营许可编号已使用")
    if db.execute(
        """SELECT 1 FROM licences WHERE store=? AND product=? AND revoked IS NULL AND start<? AND expires>?""",
        (store["code"], scope["code"], end, begin),
    ).fetchone():
        conflict("licence_overlap", "该门店已有生效区间重叠的经营许可")
    db.execute(
        "INSERT INTO licences(code,brand,store,product,start,expires) VALUES(?,?,?,?,?,?)",
        (code, who.org, store["code"], scope["code"], begin, end),
    )
    journal.add(db, now, "licence_issued", who.code, code, audiences=(who.org, store["code"]),
                details={"product": scope["code"], "start": begin, "end": end})
    return describe(licence(db, code), now)


def describe(row, now):
    if row["revoked"] is not None:
        state = "revoked"
    elif now < row["start"]:
        state = "scheduled"
    elif now >= row["expires"]:
        state = "expired"
    else:
        state = "current"
    answer = {key: row[key] for key in ("code", "brand", "store", "product", "start", "expires", "revoked")}
    return answer | {"state": state, "channel": "onsite"}


def stop(db, now, who, data):
    object_fields(data, ("licence",))
    require_issuer(db, now, who)
    row = licence(db, data["licence"])
    if row["brand"] != who.org:
        forbidden()
    changed = row["revoked"] is None
    if changed:
        db.execute("UPDATE licences SET revoked=? WHERE code=?", (now, row["code"]))
        journal.add(db, now, "licence_revoked", who.code, row["code"], audiences=(who.org, row["store"]),
                    details={"product": row["product"]})
    return describe(licence(db, row["code"]), now) | {"changed": changed}


def switch_product(db, now, who, data):
    from .types import bool_value
    object_fields(data, ("product", "active"))
    require_issuer(db, now, who)
    row = product(db, data["product"], active=False)
    if row["brand"] != who.org:
        forbidden()
    active = bool_value(data["active"])
    changed = bool(row["active"]) != active
    if changed:
        db.execute("UPDATE products SET active=? WHERE code=?", (int(active), row["code"]))
        journal.add(db, now, "product_switched", who.code, row["code"], audiences=(who.org,),
                    details={"active": active})
    return {"product": row["code"], "active": active, "changed": changed}
