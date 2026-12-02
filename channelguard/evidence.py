"""保存人工收集的渠道疑报与独立核对结论。"""

from . import identity, inventory, journal, policy
from .types import conflict, digest_field, forbidden, ident, integer, label, missing, object_fields, selection

MAX_AGE = 90 * 86_400
OUTCOMES = {"inconclusive", "outside_authorised_channel", "prior_use_confirmed"}


def report(db, now, who, document):
    object_fields(document, ("report", "product", "observed", "reference"), ("tag",))
    if who.role not in {"manager", "issuer"}:
        forbidden()
    identity.recent(db, now, who)
    sku = policy.product(db, document["product"], active=False)
    if who.kind == "brand":
        if sku["brand"] != who.org:
            forbidden()
    else:
        authorized = db.execute(
            "SELECT 1 FROM licences WHERE store=? AND product=? LIMIT 1", (who.org, sku["code"]),
        ).fetchone()
        if not authorized:
            forbidden()
    code = ident(document["report"], "疑报编号")
    reference = digest_field(document["reference"])
    observed = integer(document["observed"], "观察时间", lower=max(0, now - MAX_AGE), upper=now)
    if db.execute("SELECT 1 FROM observations WHERE code=?", (code,)).fetchone():
        conflict("report_duplicate", "疑报编号已经登记")
    matched = inventory.by_tag(db, document["tag"]) if "tag" in document else None
    if matched and matched["product"] != sku["code"]:
        conflict("different_product", "提供的标识属于不同商品")
    linked = matched["code"] if matched else None
    db.execute(
        """INSERT INTO observations(code,issuer,reporter,store,product,unit,observed,submitted,reference)
           VALUES(?,?,?,?,?,?,?,?,?)""",
        (code, sku["brand"], who.code, who.org, sku["code"], linked, observed, now, reference),
    )
    journal.add(db, now, "observation_added", who.code, code, audiences=(who.org, sku["brand"]),
                details={"product": sku["code"], "observed": observed})
    return {"report": code, "state": "pending", "product": sku["code"], "observed": observed}


def get(db, identifier):
    row = db.execute("SELECT * FROM observations WHERE code=?", (ident(identifier, "疑报"),)).fetchone()
    if row is None:
        missing()
    return row


def conclude(db, now, who, document):
    object_fields(document, ("report", "result", "explanation"))
    if who.role != "auditor" or who.kind != "brand":
        forbidden()
    identity.recent(db, now, who)
    row = get(db, document["report"])
    if row["issuer"] != who.org or row["reporter"] == who.code:
        forbidden()
    if row["result"] is not None:
        conflict("report_closed", "该疑报已有核查结论")
    conclusion = selection(document["result"], OUTCOMES, "核查结论")
    note = label(document["explanation"], "说明", 160)
    prior = None
    if conclusion == "prior_use_confirmed":
        prior = db.execute("SELECT * FROM checks WHERE unit=? AND use_at<=?",
                           (row["unit"], row["observed"])).fetchone()
        if not prior:
            conflict("missing_prior_use", "没有观察时刻之前的本品牌使用记录")
    db.execute(
        """UPDATE observations SET result=?,explanation=?,reviewer=?,decided=?,check_seq=? WHERE code=?""",
        (conclusion, note, who.code, now, prior["seq"] if prior else None, row["code"]),
    )
    journal.add(db, now, "observation_closed", who.code, row["code"], audiences=(who.org, row["store"]),
                details={"result": conclusion})
    return outline(get(db, row["code"]), who)


def outline(row, who):
    base = {"report": row["code"], "product": row["product"], "observed": row["observed"],
            "submitted": row["submitted"], "status": row["result"] or "pending",
            "explanation": row["explanation"], "decided": row["decided"]}
    if who.org == row["issuer"]:
        base.update({"unit": row["unit"], "reporter": row["reporter"], "reporting_org": row["store"],
                     "reference": row["reference"], "receipt": row["check_seq"]})
    return base


def view(db, now, who, data):
    object_fields(data, ("report",))
    row = get(db, data["report"])
    if who.code != row["reporter"] and (who.role != "auditor" or who.org not in (row["issuer"], row["store"])):
        missing()
    return outline(row, who)


def queue(db, now, who, data):
    object_fields(data, optional=("after", "limit", "pending"))
    if who.role != "auditor":
        forbidden()
    from .types import bool_value
    pending = bool_value(data.get("pending", False))
    marker = ident(data["after"], "游标") if "after" in data else ""
    maximum = integer(data.get("limit", 30), "页长", lower=1, upper=80)
    rows = db.execute(
        """SELECT * FROM observations WHERE (issuer=? OR store=?) AND code>?
           AND (?=0 OR result IS NULL) ORDER BY code LIMIT ?""",
        (who.org, who.org, marker, int(pending), maximum + 1),
    ).fetchall()
    return {"items": [outline(row, who) for row in rows[:maximum]],
            "next_after": rows[maximum - 1]["code"] if len(rows) > maximum else None}
