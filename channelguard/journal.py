"""记录当时的机构参与范围并验证审计顺序。"""

import json

from .types import canonical, fingerprint, forbidden, integer, object_fields, SEQUENCE_MAX

START = "0" * 64


def event(number, now, name, actor, subject, details, audiences):
    return {"seq": number, "at": now, "name": name, "actor": actor,
            "subject": subject, "details": details, "audiences": sorted(set(audiences))}


def add(db, now, name, actor, subject, *, details=None, audiences=()):
    tip = db.execute("SELECT seq,hash FROM activity ORDER BY seq DESC LIMIT 1").fetchone()
    number, previous = (tip["seq"] + 1, tip["hash"]) if tip else (1, START)
    payload = event(number, now, name, actor, subject, details or {}, audiences)
    signature = fingerprint([previous, payload])
    db.execute(
        "INSERT INTO activity VALUES(?,?,?,?,?,?,?,?,?)",
        (number, now, name, actor, subject, canonical(payload["details"]), canonical(payload["audiences"]),
         previous, signature),
    )
    db.executemany("INSERT INTO activity_access(org,seq) VALUES(?,?)",
                   ((org, number) for org in payload["audiences"]))
    return number


def projection(row):
    return {key: row[key] for key in ("seq", "at", "name", "actor", "subject")} | {
        "details": json.loads(row["details"]),
    }


def visible(db, who, now, data):
    object_fields(data, optional=("after", "limit", "name"))
    if who.role != "auditor":
        forbidden()
    after = integer(data.get("after", 0), "游标", upper=SEQUENCE_MAX)
    size = integer(data.get("limit", 40), "页长", lower=1, upper=80)
    query = ""
    values = [who.org, after]
    if "name" in data:
        from .types import ident
        query = "AND a.name=?"
        values.append(ident(data["name"], "活动种类"))
    rows = db.execute(
        f"""SELECT a.* FROM activity a JOIN activity_access v ON a.seq=v.seq
           WHERE v.org=? AND a.seq>? {query} ORDER BY a.seq LIMIT ?""",
        (*values, size + 1),
    ).fetchall()
    results = [projection(row) for row in rows[:size]]
    return {"items": results, "next_after": results[-1]["seq"] if len(rows) > size else None}


def verify(db):
    previous, index = START, 1
    for row in db.execute("SELECT * FROM activity ORDER BY seq"):
        if row["seq"] != index or row["previous"] != previous:
            return {"ok": False, "reason": "chain", "seq": index}
        expected = [record[0] for record in db.execute(
            "SELECT org FROM activity_access WHERE seq=? ORDER BY org", (index,),
        )]
        try:
            actual, details = json.loads(row["audiences"]), json.loads(row["details"])
        except (TypeError, ValueError):
            return {"ok": False, "reason": "payload", "seq": index}
        if expected != actual or not isinstance(details, dict):
            return {"ok": False, "reason": "audience", "seq": index}
        payload = event(index, row["at"], row["name"], row["actor"], row["subject"], details, actual)
        if row["hash"] != fingerprint([previous, payload]):
            return {"ok": False, "reason": "digest", "seq": index}
        previous = row["hash"]
        index += 1
    return {"ok": True, "count": index - 1, "head": previous}
