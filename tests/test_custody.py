"""从收货和退回入口观察经营权限、货品持有及竞争。"""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from channelguard.types import Error

from fixture import Bench


class CustodyTests(Bench):
    def test_licence_adjacent_windows_and_stock_remain_distinct(self):
        self.product()
        old_end = self.at + 45
        self.licence("east", end=old_end)
        self.assert_error("licence_overlap", self.licence, "east", "overlap", self.at + 10, old_end + 30)
        next_rule = self.licence("east", "next-rule", old_end, old_end + 60)
        self.assertEqual(next_rule["state"], "scheduled")
        tags = self.lot("item-one", "item-two")
        self.offer("first-box", "east", "item-one")
        self.receive("first-box", "east", "item-one")
        old = self.offer("second-box", "east", "item-two")
        self.assertEqual(old["expires"], old_end)
        self.at = old_end
        self.assert_error("transfer_expired", self.receive, "second-box", "east", "item-two")
        one = self.use(tags["item-one"], "new-window")
        self.assertEqual(one["payload"]["licence"], "next-rule")
        self.assertEqual(self.app.sweep()["canceled_transfers"], ["second-box"])
        self.offer("third-box", "east", "item-two")
        self.receive("third-box", "east", "item-two")
        self.assertTrue(self.app.inspect()["ok"])

    def test_bad_receipt_rolls_back_and_does_not_consume_request_id(self):
        self.product()
        self.licence("east")
        tags = self.lot("item-one", "item-two")
        move = self.offer("east-parcel", "east", "item-one", "item-two")
        self.assertEqual(move["state"], "offered")
        self.assert_error("forbidden", self.receive, "east-parcel", "west", "item-one", "item-two")
        self.assert_error("duplicate", self.receive, "east-parcel", "east", "item-one", "item-one")
        self.assert_error("manifest_mismatch", self.receive, "east-parcel", "east", "item-one")
        before = self.call("brand-issuer", "list-stock", "still-locked", {"state": "locked"})
        self.assertEqual([item["holder"] for item in before["items"]], ["demo-brand", "demo-brand"])
        before_use = self.use(tags["item-one"], "too-early")
        self.assertEqual(before_use["reason"], "label_unavailable")
        receipt = self.receive("east-parcel", "east", "item-two", "item-one")
        self.assertEqual(receipt["state"], "received")
        self.assertEqual(receipt, self.receive("east-parcel", "east", "item-two", "item-one"))
        self.assertEqual(self.use(tags["item-one"], "too-early"), before_use)
        self.assertTrue(self.use(tags["item-one"], "current-fact")["accepted"])
        self.assertEqual(self.count("checks"), 1)

    def test_parallel_double_use_preserves_one_author_and_receipt(self):
        tags = self.moved("item-one")
        people = ("east-manager", "east-clerk")
        for person in people:
            if person not in self.tokens:
                self.signin(person)
        ready = Barrier(len(people))

        def attempt(person):
            ready.wait(timeout=5)
            return person, self.use(tags["item-one"], "same-local-key", person)

        with ThreadPoolExecutor(max_workers=2) as workers:
            results = dict(workers.map(attempt, people))
        accepted = [person for person, result in results.items() if result["accepted"]]
        self.assertEqual(len(accepted), 1)
        winner = accepted[0]
        loser = next(person for person in people if person != winner)
        self.assertEqual(results[loser]["reason"], "already_used")
        self.assertEqual(results[winner]["payload"]["operator"], winner)
        self.assertEqual(self.use(tags["item-one"], "same-local-key", winner), results[winner])
        self.assertEqual(self.count("checks"), 1)
        self.assertTrue(self.app.inspect()["ok"])

    def test_parallel_use_and_return_admit_exactly_one_lifecycle(self):
        tags = self.moved("item-one")
        self.signin("east-clerk")
        ready = Barrier(2)

        def checkout():
            ready.wait(timeout=5)
            return self.use(tags["item-one"], "counter-order")

        def return_to_brand():
            ready.wait(timeout=5)
            try:
                return self.return_request("refund-box", "item-one")
            except Error as error:
                return {"error": error.kind}

        with ThreadPoolExecutor(max_workers=2) as workers:
            check, returned = workers.submit(checkout), workers.submit(return_to_brand)
            check, returned = check.result(timeout=7), returned.result(timeout=7)
        if check["accepted"]:
            self.assertEqual(returned, {"error": "not_returnable"})
            self.assertEqual((self.count("checks"), self.count("returns")), (1, 0))
        else:
            self.assertEqual(check["reason"], "stock_unavailable")
            self.assertEqual(returned["state"], "requested")
            self.assertEqual(self.return_receive("refund-box", "item-one")["state"], "received")
            self.assertEqual((self.count("checks"), self.count("returns")), (0, 1))
        self.assertTrue(self.app.inspect()["ok"])

    def test_return_then_dispatch_again_preserves_actual_custody_and_visibility(self):
        tags = self.moved("item-one", "item-two")
        self.licence("west")
        sent_back = self.return_request("refund-box", "item-one", "item-two")
        self.assertEqual(sent_back["store"], "store-east")
        self.assert_error("not_found", self.call, "west-manager", "view-return", "no-return", {"return": "refund-box"})
        self.assert_error("manifest_mismatch", self.return_receive, "refund-box", "item-one")
        self.assertEqual(self.use(tags["item-one"], "while-returning")["reason"], "stock_unavailable")
        self.assertEqual(self.return_receive("refund-box", "item-two", "item-one")["state"], "received")
        self.offer("redirect-west", "west", "item-one")
        self.receive("redirect-west", "west", "item-one")
        self.assertEqual(self.use(tags["item-one"], "previous-holder")["reason"], "label_unavailable")
        verified = self.use(tags["item-one"], "west-consumer", "west-clerk")
        self.assertEqual(verified["payload"]["store"], "store-west")
        east = self.call("east-audit", "unit-timeline", "east-trace", {"unit": "item-one"})
        west = self.call("west-audit", "unit-timeline", "west-trace", {"unit": "item-one"})
        self.assertIn("return_received", {entry["name"] for entry in east["items"]})
        self.assertNotIn("unit_used", {entry["name"] for entry in east["items"]})
        self.assertIn("unit_used", {entry["name"] for entry in west["items"]})
        self.assertNotIn("return_received", {entry["name"] for entry in west["items"]})
        self.assertTrue(self.app.inspect()["ok"])

    def test_expired_return_releases_stock_only_after_sweep(self):
        tags = self.moved("item-one")
        cutoff = self.at + 2
        self.return_request("short-return", "item-one", expires=cutoff)
        self.at = cutoff
        listing = self.call("east-manager", "list-returns", "only-open", {"open_only": True})
        self.assertEqual(listing["items"], [])
        data = self.call("east-manager", "view-return", "view-expired", {"return": "short-return"})
        self.assertEqual(data["state"], "expired")
        self.assert_error("return_expired", self.return_receive, "short-return", "item-one")
        self.assertEqual(self.use(tags["item-one"], "before-sweep")["reason"], "stock_unavailable")
        self.assertEqual(self.app.sweep()["canceled_returns"], ["short-return"])
        self.assertEqual(self.app.sweep()["canceled_returns"], [])
        self.assertTrue(self.use(tags["item-one"], "after-sweep")["accepted"])
        self.assertTrue(self.app.inspect()["ok"])

    def test_revocation_cancels_unreceived_box_and_preserves_used_receipt(self):
        self.product()
        self.licence("east")
        tags = self.lot("item-one", "item-two", "item-three")
        self.offer("older-box", "east", "item-one", "item-two")
        self.receive("older-box", "east", "item-two", "item-one")
        self.offer("new-box", "east", "item-three")
        used = self.use(tags["item-one"], "before-change")
        body = {"licence": "lic-east"}
        revoked = self.call("brand-issuer", "stop-licence", "revoke-rule", body)
        self.assertEqual(revoked["canceled_transfers"], ["new-box"])
        self.assertEqual(self.call("brand-issuer", "stop-licence", "revoke-rule", body), revoked)
        self.assert_error("transfer_closed", self.receive, "new-box", "east", "item-three")
        self.assertEqual(self.use(tags["item-two"], "revoked-at-use")["reason"], "no_licence")
        proof = {"payload": used["payload"], "seal": used["seal"]}
        self.assertEqual(self.app.verify(proof)["status"], "licence_now_revoked")
        blocked = self.call("east-manager", "blocked-stock", "show-stale-stock", {})
        self.assertEqual([(item["code"], item["reason"]) for item in blocked["items"]], [("item-two", "no_licence")])
        self.assertTrue(self.app.inspect()["ok"])

    def test_hold_distinguishes_unused_stock_and_frozen_history(self):
        self.product()
        self.licence("east")
        self.licence("west")
        tags = self.lot("item-one", "item-two", "item-three")
        self.offer("older-box", "east", "item-one", "item-two")
        self.receive("older-box", "east", "item-one", "item-two")
        used = self.use(tags["item-one"], "before-hold")
        self.offer("new-box", "west", "item-three")
        held = self.call("brand-issuer", "hold-lot", "hold-request", {"lot": "shipment", "reason": "核查包装状况"})
        self.assertEqual(held["canceled_transfers"], ["new-box"])
        self.assertEqual(self.use(tags["item-two"], "after-hold")["reason"], "lot_held")
        self.assertEqual(self.use(tags["item-two"], "online-after-hold", channel="online")["reason"], "channel_forbidden")
        self.assertEqual(self.use(tags["item-two"], "other-holder", "west-clerk")["reason"], "label_unavailable")
        returned = self.return_request("quarantine-box", "item-two")
        self.assertEqual(returned["state"], "requested")
        self.assertEqual(self.return_receive("quarantine-box", "item-two")["state"], "received")
        self.assert_error("lot_held", self.offer, "prohibited-resend", "east", "item-two")
        self.assertEqual(self.app.verify({"payload": used["payload"], "seal": used["seal"]})["status"], "lot_now_held")
        self.assertTrue(self.app.inspect()["ok"])
