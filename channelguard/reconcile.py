"""离线检查单位流向、许可及实际核验的相互引用。"""

import json

from . import checks, evidence, identity, inventory, journal, returns


def discrepancy(domain, code, reason):
    return {"record": code, "domain": domain, "reason": reason}


def transfer_issues(db):
    for item in db.execute("SELECT * FROM transfers ORDER BY code"):
        yield from transfer_authority(db, item)
        links = db.execute(
            """SELECT t.locked_revision,u.code,u.revision,u.holder,u.transfer,u.state,u.lot
               FROM transfer_units t JOIN units u ON t.unit=u.code
               WHERE t.transfer=? ORDER BY u.code""",
            (item["code"],),
        ).fetchall()
        if not links:
            yield discrepancy("transfer", item["code"], "empty_manifest")
        if any(link["lot"] != item["lot"] or link["revision"] < link["locked_revision"] for link in links):
            yield discrepancy("transfer", item["code"], "wrong_manifest")
        for row in links:
            if item["state"] == "offered" and (
                row["revision"] != row["locked_revision"] or row["state"] != "locked"
                or row["holder"] != item["source"] or row["transfer"] != item["code"]
            ):
                yield discrepancy("transfer", item["code"], "open_reservation")
                break


def transfer_authority(db, row):
    code = row["code"]
    lot = db.execute("SELECT * FROM lots WHERE code=?", (row["lot"],)).fetchone()
    licence = db.execute("SELECT * FROM licences WHERE code=?", (row["licence"],)).fetchone()
    creator = identity.lookup(db, row["originator"])
    if (row["source"] != row["brand"] or lot["brand"] != row["brand"]
            or creator["org"] != row["source"] or creator["role"] != "issuer"
            or licence["product"] != lot["product"] or licence["store"] != row["destination"]
            or licence["brand"] != row["brand"]):
        yield discrepancy("transfer", code, "authority")
    if not licence["start"] <= row["created"] < row["expires"] <= licence["expires"]:
        yield discrepancy("transfer", code, "authorization_window")
    if row["state"] == "offered":
        if any(row[key] is not None for key in ("recipient", "closed", "reason")):
            yield discrepancy("transfer", code, "open_fields")
    elif row["state"] == "received":
        recipient = identity.lookup(db, row["recipient"])
        if (not recipient or recipient["org"] != row["destination"] or recipient["role"] != "manager"
                or row["reason"] is not None or row["closed"] is None
                or not row["created"] <= row["closed"] < row["expires"]
                or licence["revoked"] is not None and row["closed"] > licence["revoked"]
                or lot["held"] is not None and row["closed"] > lot["held"]):
            yield discrepancy("transfer", code, "receipt_authority")
    elif row["state"] == "canceled":
        if (row["recipient"] is not None or row["closed"] is None
                or row["closed"] < row["created"] or not row["reason"]):
            yield discrepancy("transfer", code, "cancellation_fields")
    else:
        yield discrepancy("transfer", code, "unknown_state")


def unit_issues(db, key):
    query = """SELECT u.*,l.product,l.brand FROM units u JOIN lots l ON u.lot=l.code ORDER BY u.code"""
    for item in db.execute(query):
        code = item["code"]
        if item["state"] not in {"available", "locked", "returning", "used"} or item["revision"] < 1:
            yield discrepancy("unit", code, "unknown_state")
        model_hash = identity.digest_token(inventory.tag_for(key, code))
        if model_hash != item["tag_hash"]:
            yield discrepancy("unit", code, "label_key")
        move = item["transfer"]
        if (item["state"] == "locked") != (move is not None):
            yield discrepancy("unit", code, "reservation_state")
        if move:
            parent = db.execute("SELECT * FROM transfers WHERE code=?", (move,)).fetchone()
            binding = db.execute("SELECT 1 FROM transfer_units WHERE transfer=? AND unit=?", (move, code)).fetchone()
            if not parent or parent["state"] != "offered" or not binding:
                yield discrepancy("unit", code, "reservation_reference")
        returned = item["return_id"]
        if (item["state"] == "returning") != (returned is not None):
            yield discrepancy("unit", code, "return_reference")
        if returned:
            linked = db.execute(
                """SELECT 1 FROM return_units u JOIN returns r ON u.return_id=r.code
                   WHERE r.code=? AND r.state='requested' AND u.unit=? AND u.revision=?
                    AND r.store=? AND r.lot=?""",
                (returned, code, item["revision"], item["holder"], item["lot"]),
            ).fetchone()
            if not linked:
                yield discrepancy("unit", code, "return_reservation")
        if item["holder"] != item["brand"]:
            received = db.execute(
                """SELECT 1 FROM transfer_units u JOIN transfers t ON t.code=u.transfer
                   WHERE u.unit=? AND t.destination=? AND t.state='received'""",
                (code, item["holder"]),
            ).fetchone()
            if not received:
                yield discrepancy("unit", code, "missing_receipt")
        checked = db.execute("SELECT * FROM checks WHERE unit=?", (code,)).fetchone()
        if (item["state"] == "used") != bool(checked) or (item["state"] == "used") != (item["used_at"] is not None):
            yield discrepancy("unit", code, "use_state")
        if checked:
            yield from receipt_issues(db, item, checked, key)


def receipt_issues(db, unit, row, key):
    try:
        body = json.loads(row["payload"])
        expected = {
            "format": 1, "unit": unit["code"], "lot": unit["lot"], "product": unit["product"],
            "brand": unit["brand"], "store": unit["holder"], "operator": row["operator"],
            "licence": row["licence"], "used_at": unit["used_at"], "revision": unit["revision"],
        }
        if body != expected or row["seal"] != checks.seal(key, body):
            yield discrepancy("receipt", unit["code"], "payload")
    except (TypeError, ValueError):
        yield discrepancy("receipt", unit["code"], "format")
    operator = identity.lookup(db, row["operator"])
    licence = db.execute("SELECT * FROM licences WHERE code=?", (row["licence"],)).fetchone()
    if (not operator or operator["org"] != unit["holder"] or operator["role"] not in {"clerk", "manager"}
            or not licence or licence["store"] != unit["holder"] or licence["brand"] != unit["brand"]
            or licence["product"] != unit["product"] or row["issuer"] != unit["brand"]
            or row["holder"] != unit["holder"] or row["product"] != unit["product"]
            or row["use_at"] != unit["used_at"] or row["unit_revision"] != unit["revision"]
            or not licence["start"] <= row["use_at"] < licence["expires"]
            or licence["revoked"] is not None and row["use_at"] > licence["revoked"]):
        yield discrepancy("receipt", unit["code"], "authority")


def inspect(db, key):
    wire = journal.verify(db)
    structure = db.execute("PRAGMA integrity_check(1)").fetchone()[0] == "ok"
    references = db.execute("PRAGMA foreign_key_check").fetchone() is None
    items = []
    if structure and references:
        for check in (transfer_issues(db), unit_issues(db, key), custody_issues(db), observation_issues(db), pending_return_issues(db)):
            for finding in check:
                items.append(finding)
                if len(items) >= 60:
                    break
            if len(items) >= 60:
                break
    counts = {
        table: db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
        for table in ("products", "lots", "units", "transfers", "returns", "licences", "checks", "observations")
    }
    return {"ok": structure and references and wire["ok"] and not items,
            "audit": wire, "sqlite": structure, "references": references, "issues": items, "counts": counts}


def custody_issues(db):
    for unit in db.execute("SELECT u.*,l.brand FROM units u JOIN lots l ON l.code=u.lot ORDER BY u.code"):
        facts = db.execute(
            """SELECT tu.locked_revision AS revision,t.source AS sender,t.destination AS recipient
               FROM transfer_units tu JOIN transfers t ON tu.transfer=t.code WHERE tu.unit=? AND t.state='received'
               UNION ALL
               SELECT ru.revision,r.store,r.brand
               FROM return_units ru JOIN returns r ON ru.return_id=r.code WHERE ru.unit=? AND r.state='received'
               ORDER BY revision""",
            (unit["code"], unit["code"]),
        ).fetchall()
        holder, previous = unit["brand"], 0
        for fact in facts:
            if fact["sender"] != holder or not previous < fact["revision"] < unit["revision"]:
                yield discrepancy("unit", unit["code"], "custody_sequence")
                break
            holder, previous = fact["recipient"], fact["revision"]
        if holder != unit["holder"]:
            yield discrepancy("unit", unit["code"], "custody_holder")


def observation_issues(db):
    for row in db.execute("SELECT * FROM observations ORDER BY code"):
        reporter = identity.lookup(db, row["reporter"])
        product = db.execute("SELECT * FROM products WHERE code=?", (row["product"],)).fetchone()
        if (reporter["org"] != row["store"] or reporter["role"] not in {"manager", "issuer"}
                or product["brand"] != row["issuer"] or row["observed"] > row["submitted"]):
            yield discrepancy("observation", row["code"], "report_authority")
        if row["unit"] and inventory.unit(db, row["unit"])["product"] != row["product"]:
            yield discrepancy("observation", row["code"], "wrong_product")
        if row["result"] is None:
            if any(row[key] is not None for key in ("reviewer", "decided", "explanation", "check_seq")):
                yield discrepancy("observation", row["code"], "partial_decision")
            continue
        reviewer = identity.lookup(db, row["reviewer"])
        if (row["result"] not in evidence.OUTCOMES or not reviewer or reviewer["org"] != row["issuer"]
                or reviewer["role"] != "auditor" or reviewer["code"] == row["reporter"]
                or not row["explanation"] or row["decided"] is None or row["decided"] < row["submitted"]):
            yield discrepancy("observation", row["code"], "review_authority")
        if row["result"] == "prior_use_confirmed":
            item = db.execute("SELECT * FROM checks WHERE seq=?", (row["check_seq"],)).fetchone()
            if not item or item["unit"] != row["unit"] or item["use_at"] > row["observed"]:
                yield discrepancy("observation", row["code"], "prior_use")
        elif row["check_seq"] is not None:
            yield discrepancy("observation", row["code"], "unexpected_receipt")


def pending_return_issues(db):
    for row in db.execute("SELECT * FROM returns ORDER BY code"):
        requester = identity.lookup(db, row["requester"])
        lot = db.execute("SELECT brand FROM lots WHERE code=?", (row["lot"],)).fetchone()
        if (lot["brand"] != row["brand"] or requester["org"] != row["store"] or requester["role"] != "manager"
                or row["reason"] not in returns.REASONS or row["expires"] <= row["created"]):
            yield discrepancy("return", row["code"], "authority")
        links = db.execute(
            """SELECT u.holder,u.lot,u.revision,u.state,u.return_id,r.revision AS recorded
               FROM return_units r JOIN units u ON u.code=r.unit WHERE r.return_id=?""",
            (row["code"],),
        ).fetchall()
        if not links or any(item["lot"] != row["lot"] or item["revision"] < item["recorded"] for item in links):
            yield discrepancy("return", row["code"], "wrong_manifest")
        if row["state"] == "requested" and any(
            item["holder"] != row["store"] or item["state"] != "returning"
            or item["return_id"] != row["code"] or item["recorded"] != item["revision"] for item in links
        ):
            yield discrepancy("return", row["code"], "open_reservation")
        if row["state"] == "requested":
            if any(row[key] is not None for key in ("recipient", "closed", "closure")):
                yield discrepancy("return", row["code"], "open_fields")
        elif row["state"] == "received":
            recipient = identity.lookup(db, row["recipient"])
            if (not recipient or recipient["org"] != row["brand"] or recipient["role"] != "issuer"
                    or row["closed"] is None or not row["created"] <= row["closed"] < row["expires"]
                    or row["closure"] is not None):
                yield discrepancy("return", row["code"], "recipient")
        elif row["state"] == "canceled":
            if (row["recipient"] is not None or row["closed"] is None or row["closed"] < row["created"]
                    or not row["closure"]):
                yield discrepancy("return", row["code"], "cancellation_fields")
        else:
            yield discrepancy("return", row["code"], "unknown_state")
