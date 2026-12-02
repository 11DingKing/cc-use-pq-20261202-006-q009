"""登记独立机构和成员，验证会话及重新核验。"""

import hashlib
import hmac
import secrets

from . import journal
from .types import (
    Principal, ROLES, bool_value, conflict, forbidden, ident, label, missing,
    object_fields, password, secret, selection, unauthenticated,
)

LIFETIME = 3600
RECENT = 180
FAIL_WINDOW = 900
THRESHOLD = 5
COOLDOWN = 300


def org(db, code, *, active=True):
    row = db.execute("SELECT * FROM organisations WHERE code=?", (code,)).fetchone()
    if row is None:
        missing()
    if active and not row["active"]:
        forbidden()
    return row


def lookup(db, code):
    return db.execute(
        """SELECT m.*,o.kind,o.active AS org_active,o.epoch AS org_epoch
           FROM members m JOIN organisations o ON m.org=o.code WHERE m.code=?""",
        (code,),
    ).fetchone()


def live(row):
    return bool(row and row["active"] and row["org_active"])


def digest_token(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def derive(value, salt):
    return hashlib.scrypt(value, salt=salt, n=2**14, r=8, p=1, dklen=32)


def register_org(db, now, data):
    object_fields(data, ("code", "name", "kind"))
    code = ident(data["code"], "机构")
    name = label(data["name"], "机构名称")
    kind = selection(data["kind"], ROLES, "机构角色")
    if db.execute("SELECT 1 FROM organisations WHERE code=?", (code,)).fetchone():
        conflict("organization_exists", "机构编号已使用")
    db.execute("INSERT INTO organisations(code,name,kind) VALUES(?,?,?)", (code, name, kind))
    journal.add(db, now, "organization_added", "registry", code, audiences=(code,), details={"kind": kind})
    return {"code": code, "kind": kind}


def register_member(db, now, data):
    object_fields(data, ("code", "org", "name", "role", "password"))
    parent = org(db, ident(data["org"], "机构"))
    code = ident(data["code"], "人员")
    name = label(data["name"], "显示名")
    role = selection(data["role"], ROLES[parent["kind"]], "岗位")
    if lookup(db, code):
        conflict("person_exists", "人员编号已使用")
    salt = secrets.token_bytes(16)
    material = derive(password(data["password"]), salt)
    db.execute(
        "INSERT INTO members(code,org,name,role,salt,verifier) VALUES(?,?,?,?,?,?)",
        (code, parent["code"], name, role, salt, material),
    )
    journal.add(db, now, "member_added", "registry", code, audiences=(parent["code"],), details={"role": role})
    return {"code": code, "org": parent["code"], "role": role}


def load_registry(db, now, data):
    object_fields(data, optional=("organisations", "members"))
    if not data or not any(data.values()):
        conflict("registry_empty", "须提交至少一项登记")
    for values in data.values():
        if not isinstance(values, list) or len(values) > 80:
            conflict("registry_size", "每类最多登记 80 项")
    return {
        "organisations": [register_org(db, now, entry) for entry in data.get("organisations", [])],
        "members": [register_member(db, now, entry) for entry in data.get("members", [])],
    }


def decide_password(db, now, principal, typed):
    mark = db.execute("SELECT * FROM attempts WHERE code=?", (principal,)).fetchone()
    if mark and mark["cooldown"] > now:
        return None, "cooldown"
    row = lookup(db, principal)
    value = derive(typed, row["salt"] if row else bytes(16))
    correct = hmac.compare_digest(value, row["verifier"] if row else bytes(32))
    if correct and live(row):
        db.execute("DELETE FROM attempts WHERE code=?", (principal,))
        return row, None
    if mark and not mark["cooldown"] and now < mark["start"] + FAIL_WINDOW:
        start, quantity = mark["start"], mark["quantity"] + 1
    else:
        start, quantity = now, 1
    hold = now + COOLDOWN if quantity >= THRESHOLD else 0
    db.execute(
        """INSERT INTO attempts VALUES(?,?,?,?)
           ON CONFLICT(code) DO UPDATE SET start=excluded.start,quantity=excluded.quantity,cooldown=excluded.cooldown""",
        (principal, start, quantity, hold),
    )
    return None, "mismatch"


def signin(db, now, data):
    object_fields(data, ("principal", "password"))
    principal = ident(data["principal"], "人员")
    row, error = decide_password(db, now, principal, password(data["password"]))
    if error:
        return None, error
    token = secrets.token_urlsafe(32)
    code = "ses_" + secrets.token_hex(16)
    db.execute(
        """INSERT INTO sessions(code,owner,token_hash,epoch,org_epoch,start,expires)
           VALUES(?,?,?,?,?,?,?)""",
        (code, principal, digest_token(token), row["epoch"], row["org_epoch"], now, now + LIFETIME),
    )
    return {"session": token, "principal": principal, "role": row["role"], "expires": now + LIFETIME}, None


def session(db, code):
    return db.execute("SELECT * FROM sessions WHERE code=?", (code,)).fetchone()


def resolve(db, now, token):
    if not secret(token):
        unauthenticated()
    row = db.execute("SELECT * FROM sessions WHERE token_hash=?", (digest_token(token),)).fetchone()
    if not row or row["stopped"] is not None or not row["start"] <= now < row["expires"]:
        unauthenticated()
    member = lookup(db, row["owner"])
    if not live(member) or member["epoch"] != row["epoch"] or member["org_epoch"] != row["org_epoch"]:
        unauthenticated()
    return Principal(member["code"], member["org"], member["kind"], member["role"], row["code"])


def renew(db, now, who, data):
    object_fields(data, ("password",))
    _, error = decide_password(db, now, who.code, password(data["password"]))
    if error:
        return None, error
    db.execute("UPDATE sessions SET rechecked=? WHERE code=?", (now, who.session))
    return {"confirmed_at": now, "until": min(now + RECENT, session(db, who.session)["expires"])}, None


def recent(db, now, who):
    when = session(db, who.session)["rechecked"]
    if when is None or not 0 <= now - when < RECENT:
        from .types import fail
        fail("recent_proof", "操作需要重新核验身份", 403)


def signout(db, now, who, data):
    object_fields(data)
    db.execute("UPDATE sessions SET stopped=? WHERE code=?", (now, who.session))
    return {"stopped": now}


def profile(db, now, who, data):
    object_fields(data)
    row = session(db, who.session)
    return {"principal": who.code, "org": who.org, "role": who.role,
            "expires": row["expires"], "rechecked": row["rechecked"]}


def toggle(db, now, mode, code, active):
    code, active = ident(code), bool_value(active)
    if mode == "org":
        row, table, audience = org(db, code, active=False), "organisations", code
    elif mode == "member":
        row, table = lookup(db, code), "members"
        if not row:
            missing()
        audience = row["org"]
        if active:
            org(db, audience)
    else:
        from .types import fail
        fail("registry_mode", "对象必须是机构或人员")
    changed = bool(row["active"]) != active
    if changed:
        db.execute(f"UPDATE {table} SET active=?,epoch=epoch+1 WHERE code=?", (int(active), code))
        if mode == "org":
            db.execute(
                """UPDATE sessions SET stopped=? WHERE stopped IS NULL AND owner IN
                   (SELECT code FROM members WHERE org=?)""", (now, code),
            )
        else:
            db.execute("UPDATE sessions SET stopped=? WHERE stopped IS NULL AND owner=?", (now, code))
        journal.add(db, now, "registry_changed", "registry", code, audiences=(audience,),
                    details={"kind": mode, "active": active})
    return {"code": code, "active": active, "changed": changed}


def reset(db, now, code, candidate):
    person = lookup(db, ident(code))
    if person is None:
        missing()
    salt = secrets.token_bytes(16)
    db.execute("UPDATE members SET salt=?,verifier=?,epoch=epoch+1 WHERE code=?",
               (salt, derive(password(candidate), salt), code))
    db.execute("UPDATE sessions SET stopped=? WHERE owner=? AND stopped IS NULL", (now, code))
    db.execute("DELETE FROM attempts WHERE code=?", (code,))
    journal.add(db, now, "password_reset", "registry", code, audiences=(person["org"],))
    return {"code": code, "reset_at": now}


def clean(db, now):
    result = db.execute("DELETE FROM attempts WHERE start<=? AND cooldown<=?", (now - FAIL_WINDOW, now))
    return result.rowcount


def sessions(db, now, who, data):
    from .types import integer
    object_fields(data, optional=("limit",))
    size = integer(data.get("limit", 30), "页长", lower=1, upper=80)
    records = db.execute(
        """SELECT code,start,expires,rechecked FROM sessions WHERE owner=? AND stopped IS NULL AND expires>?
           ORDER BY start DESC,code LIMIT ?""",
        (who.code, now, size + 1),
    ).fetchall()
    return {"items": [dict(row) | {"current": row["code"] == who.session} for row in records[:size]],
            "truncated": len(records) > size}


def retire(db, now, who, data):
    object_fields(data, ("session",))
    code = ident(data["session"], "会话")
    recent(db, now, who)
    row = session(db, code)
    if not row or row["owner"] != who.code:
        missing()
    if row["stopped"] is not None:
        return {"stopped": row["stopped"], "changed": False}
    db.execute("UPDATE sessions SET stopped=? WHERE code=?", (now, code))
    journal.add(db, now, "session_retired", who.code, who.code, audiences=(who.org,))
    return {"stopped": now, "changed": True}


def report(db, now, data):
    from .types import integer
    object_fields(data, ("org",), ("after", "limit"))
    chosen = org(db, ident(data["org"], "机构"), active=False)
    after = ident(data["after"], "游标") if "after" in data else ""
    size = integer(data.get("limit", 40), "页长", lower=1, upper=80)
    rows = db.execute(
        """SELECT m.code,m.role,m.active,m.epoch,
           (SELECT count(*) FROM sessions s WHERE s.owner=m.code AND stopped IS NULL AND expires>?) AS sessions
           FROM members m WHERE m.org=? AND m.code>? ORDER BY m.code LIMIT ?""",
        (now, chosen["code"], after, size + 1),
    ).fetchall()
    return {"org": chosen["code"], "active": bool(chosen["active"]),
            "items": [dict(row) | {"active": bool(row["active"])} for row in rows[:size]],
            "next_after": rows[size - 1]["code"] if len(rows) > size else None}
