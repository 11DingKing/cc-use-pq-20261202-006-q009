"""检查疑报归因、受限导出和离线对账的历史边界。"""

from copy import deepcopy
import sqlite3
import stat

from channelguard import archive
from channelguard.types import fingerprint

from fixture import Bench


class EvidenceTests(Bench):
    def observation(self, tag=None, code="online-reference", observed=None):
        data = {"report": code, "product": "care-kit",
                "reference": fingerprint("本地合成网页"), "observed": self.at if observed is None else observed}
        if tag:
            data["tag"] = tag
        return self.call("east-manager", "report-observation", f"report-{code}", data)

    def finding(self, code, result, person="brand-audit", request="find-result"):
        return self.call(person, "resolve-observation", request, {
            "report": code, "result": result, "explanation": "核对该疑报的观察与内部凭据",
        })

    def test_later_use_is_never_evidence_for_earlier_observation(self):
        tags = self.moved("item-one")
        original = self.at
        filed = self.observation(tags["item-one"])
        self.assertEqual(filed["state"], "pending")
        self.at += 5
        used = self.use(tags["item-one"], "later-store-use")
        self.assertTrue(used["accepted"])
        self.assert_error("missing_prior_use", self.finding, "online-reference", "prior_use_confirmed")
        self.assert_error("forbidden", self.finding, "online-reference", "inconclusive", "brand-issuer")
        awaiting = self.call("brand-audit", "list-observations", "queue", {"pending": True})
        self.assertEqual([row["report"] for row in awaiting["items"]], ["online-reference"])
        self.assertEqual(awaiting["items"][0]["observed"], original)
        closed = self.finding("online-reference", "inconclusive")
        self.assertEqual(closed["status"], "inconclusive")
        self.assertIsNone(closed["receipt"])
        self.assertEqual(self.call("brand-audit", "list-observations", "empty", {"pending": True})["items"], [])
        self.assertTrue(self.app.inspect()["ok"])

    def test_independent_auditor_can_confirm_prior_use_with_scoped_readback(self):
        tags = self.moved("item-one")
        used = self.use(tags["item-one"], "counter-use")
        self.at += 1
        result = self.observation(tags["item-one"])
        self.assertEqual(result["product"], "care-kit")
        self.assert_error("forbidden", self.finding, "online-reference", "prior_use_confirmed", "east-audit")
        closed = self.finding("online-reference", "prior_use_confirmed")
        self.assertEqual(closed["receipt"], used["receipt"])
        self.assertEqual(closed["unit"], "item-one")
        lookup = {"report": "online-reference"}
        store = self.call("east-manager", "view-observation", "observed-status", lookup)
        self.assertEqual(store["status"], "prior_use_confirmed")
        self.assertFalse({"unit", "receipt", "reference", "reporter"} & store.keys())
        self.assert_error("not_found", self.call, "west-audit", "view-observation", "out-of-scope", lookup)
        self.assert_error("report_closed", self.finding, "online-reference", "inconclusive", "brand-audit", "different-result")
        self.assertTrue(self.app.inspect()["ok"])

    def test_observation_without_a_label_is_kept_without_inventing_a_receipt(self):
        self.product()
        self.licence("east")
        self.observation()
        self.assert_error("missing_prior_use", self.finding, "online-reference", "prior_use_confirmed")
        completed = self.finding("online-reference", "outside_authorised_channel")
        self.assertIsNone(completed["unit"])
        self.assertIsNone(completed["receipt"])
        self.assertEqual(completed["status"], "outside_authorised_channel")
        self.assertTrue(self.app.inspect()["ok"])

    def test_transactional_export_retains_original_population_and_audience(self):
        tags = self.moved("item-one", "item-two", "item-three")
        self.licence("west")
        self.return_request("refund-box", "item-three")
        self.return_receive("refund-box", "item-three")
        self.offer("west-parcel", "west", "item-three")
        self.receive("west-parcel", "west", "item-three")
        only_east = self.use(tags["item-one"], "east-use")
        only_west = self.use(tags["item-three"], "west-use", "west-clerk")
        range_query = {"start": self.at, "end": self.at + 10, "product": "care-kit"}
        own = self.call("east-audit", "export-receipts", "east-export", range_query)
        self.assertEqual([row["receipt"] for row in own["bundle"]["receipts"]], [only_east["receipt"]])
        self.assertEqual(own["bundle"]["watermark"], only_west["receipt"])
        self.assert_error("forbidden", self.call, "east-manager", "export-receipts", "manager-export", range_query)
        self.assert_error("not_found", self.call, "east-audit", "view-receipt", "foreign-receipt",
                          {"receipt": only_west["receipt"]})
        self.at += 1
        later = self.use(tags["item-two"], "after-bundle")
        self.assertTrue(later["accepted"])
        self.assertEqual(self.call("east-audit", "export-receipts", "east-export", range_query), own)
        result = self.app.verify_pack(own)
        self.assertEqual((result["valid"], result["count"], result["organisation"]), (True, 1, "store-east"))
        latest = self.call("brand-audit", "export-receipts", "brand-export", range_query)
        self.assertEqual([row["receipt"] for row in latest["bundle"]["receipts"]],
                         [only_east["receipt"], only_west["receipt"], later["receipt"]])
        self.assertTrue(self.app.verify_pack(latest)["valid"])
        forged = deepcopy(own)
        forged["bundle"]["receipts"][0]["payload"]["store"] = "store-west"
        self.assertEqual(self.app.verify_pack(forged), {"valid": False, "reason": "seal"})

    def test_receipt_mutation_is_detected_and_database_prevents_updates(self):
        tags = self.moved("item-one")
        original = self.use(tags["item-one"], "checkout")
        signed = {"payload": original["payload"], "seal": original["seal"]}
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.transaction(write=True) as db:
                db.execute("UPDATE checks SET use_at=use_at+1 WHERE seq=?", (original["receipt"],))
        altered = signed | {"payload": signed["payload"] | {"revision": 200}}
        self.assertEqual(self.app.verify(altered), {"valid": False, "reason": "seal"})
        current = self.app.verify(signed)
        self.assertTrue(current["valid"])
        self.assertEqual(current["receipt"], original["receipt"])
        self.assertEqual(current["status"], "retained")

    def test_archive_remains_a_valid_independent_snapshot_after_new_transactions(self):
        tags = self.moved("item-one")
        archive_path = self.path / "audited.sqlite3"
        created = archive.create(self.store, self.key, archive_path)
        self.assertTrue(created["ok"])
        self.assertEqual(created["counts"]["checks"], 0)
        self.assertEqual(stat.S_IMODE(archive_path.stat().st_mode), 0o600)
        self.assertTrue(self.use(tags["item-one"], "after-archive")["accepted"])
        self.assertEqual(self.app.inspect()["counts"]["checks"], 1)
        unchanged = archive.inspect(archive_path, self.key)
        self.assertEqual(unchanged["sha256"], created["sha256"])
        self.assertEqual(unchanged["counts"]["checks"], 0)
        self.assert_error("file_exists", archive.create, self.store, self.key, archive_path)
        wrong_key = archive.inspect(archive_path, bytes(32))
        self.assertFalse(wrong_key["ok"])
        self.assertIn("label_key", {item["reason"] for item in wrong_key["issues"]})

    def test_custody_audit_flags_inconsistent_but_structurally_valid_record(self):
        self.moved("item-one")
        with self.store.transaction(write=True) as db:
            db.execute("UPDATE units SET holder='store-west' WHERE code='item-one'")
        bad = self.app.inspect()
        self.assertTrue(bad["sqlite"])
        self.assertTrue(bad["references"])
        self.assertFalse(bad["ok"])
        details = {item["reason"] for item in bad["issues"]}
        self.assertTrue({"custody_holder", "missing_receipt"} <= details)
        rejected = self.path / "unsafe.sqlite3"
        self.assert_error("copy_integrity", archive.create, self.store, self.key, rejected)
        self.assertFalse(rejected.exists())

    def test_missing_review_timestamp_is_an_audit_finding(self):
        self.moved("item-one")
        self.observation()
        self.finding("online-reference", "inconclusive")
        with self.store.transaction(write=True) as db:
            db.execute("UPDATE observations SET decided=NULL WHERE code='online-reference'")
        audit = self.app.inspect()
        self.assertFalse(audit["ok"])
        self.assertIn({"record": "online-reference", "domain": "observation", "reason": "review_authority"},
                      audit["issues"])
