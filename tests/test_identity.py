"""检查身份有效期、机构隔离和变更后的事务决定。"""

from channelguard.identity import COOLDOWN, LIFETIME, RECENT

from fixture import Bench


class IdentityTests(Bench):
    def test_retry_counts_are_persistent_and_expiry_is_half_open(self):
        applicant = "east-manager"
        account = {"principal": applicant, "password": "incorrect-local-pass"}
        for _ in range(5):
            problem = self.assert_error("authentication", self.app.signin, account)
            self.assertEqual(problem.status, 401)
        correct = {"principal": applicant, "password": self.passwords[applicant]}
        self.assertEqual(self.assert_error("signin_limited", self.app.signin, correct).status, 429)
        self.at += COOLDOWN - 1
        self.assert_error("signin_limited", self.app.signin, correct)
        self.at += 1
        result = self.app.signin(correct)
        self.assertEqual(result["principal"], applicant)
        self.assertEqual(result["expires"], self.at + LIFETIME)
        self.assertEqual(self.count("attempts"), 0)
        self.at = result["expires"] - 1
        document = {"action": "profile", "request": "show-profile", "body": {}}
        self.assertEqual(self.app.call(result["session"], document)["org"], "store-east")
        self.at += 1
        self.assert_error("authentication", self.app.call, result["session"], document)

    def test_failed_signin_has_same_contract_for_unregistered_person(self):
        existing = {"principal": "east-manager", "password": "wrong-test-password"}
        unknown = existing | {"principal": "absent-manager"}
        first = self.assert_error("authentication", self.app.signin, existing)
        second = self.assert_error("authentication", self.app.signin, unknown)
        self.assertEqual((first.status, first.message), (second.status, second.message))
        self.assertEqual(self.count("sessions"), 0)
        self.assertEqual(self.count("attempts"), 2)

    def test_sensitive_operations_require_current_session_confirmation(self):
        principal = "brand-issuer"
        self.signin(principal, confirmed=False)
        entry = {"product": "care-kit", "name": "合成耗材"}
        self.assert_error("recent_proof", self.call, principal, "catalogue", "new-product", entry)
        self.assertEqual(self.count("products"), 0)
        rechecked = self.recheck(principal)
        self.assertEqual(rechecked["until"], self.at + RECENT)
        self.at += RECENT
        self.assert_error("recent_proof", self.call, principal, "catalogue", "new-product", entry)
        self.recheck(principal)
        completed = self.call(principal, "catalogue", "new-product", entry)
        self.assertEqual(completed["brand"], "demo-brand")
        self.assertEqual(self.count("products"), 1)
        self.assert_error("request_reused", self.call, principal, "catalogue", "new-product",
                          entry | {"name": "变更名称"})

    def test_list_and_retire_only_owned_sessions(self):
        person = "east-manager"
        first = self.signin(person)
        second = self.signin(person)
        rival = "west-manager"
        self.signin(rival)
        rivals = self.call(rival, "list-sessions", "rival-list", {})["items"]
        view = self.call(person, "list-sessions", "session-list", {})
        self.assertEqual(len(view["items"]), 2)
        self.assertEqual(sum(item["current"] for item in view["items"]), 1)
        self.assert_error("not_found", self.call, person, "retire-session", "rival-session",
                          {"session": rivals[0]["code"]})
        target = next(item["code"] for item in view["items"] if not item["current"])
        self.assertTrue(self.call(person, "retire-session", "remove-other", {"session": target})["changed"])
        self.assertFalse(self.call(person, "retire-session", "same-other", {"session": target})["changed"])
        query = {"action": "profile", "request": "check-owner", "body": {}}
        self.assert_error("authentication", self.app.call, first, query)
        self.assertEqual(self.app.call(second, query)["principal"], person)
        self.assertEqual(len(self.call(person, "list-sessions", "now-active", {})["items"]), 1)

    def test_password_reset_invalidates_previous_session_and_open_return(self):
        tags = self.moved("item-one", "item-two")
        self.return_request("refund-box", "item-one")
        used = self.use(tags["item-two"], "used-then-reset")
        former = self.tokens["east-manager"]
        original = self.passwords["east-manager"]
        new = "replacement-demo-password"
        change = self.app.reset("east-manager", new)
        self.assertEqual(change["canceled_returns"], ["refund-box"])
        self.assert_error("authentication", self.app.signin, {"principal": "east-manager", "password": original})
        document = {"action": "view-return", "request": "now-closed", "body": {"return": "refund-box"}}
        self.assert_error("authentication", self.app.call, former, document)
        self.passwords["east-manager"] = new
        fresh = self.signin("east-manager")
        self.assertEqual(self.app.call(fresh, document)["closure"], "identity_reset")
        self.assertTrue(self.app.verify({"payload": used["payload"], "seal": used["seal"]})["valid"])
        self.assertTrue(self.use(tags["item-one"], "used-after-reset")["accepted"])
        self.assertTrue(self.app.inspect()["ok"])

    def test_org_epoch_change_closes_inbound_and_outbound_obligations(self):
        self.moved("item-one", "item-two")
        self.return_request("refund-box", "item-one")
        self.lot("item-three", lot="second-lot")
        self.offer("pending-box", "east", "item-three", lot="second-lot")
        self.signin("east-clerk")
        result = self.app.switch("org", "store-east", False)
        self.assertEqual(result["canceled_transfers"], ["pending-box"])
        self.assertEqual(result["canceled_returns"], ["refund-box"])
        self.assertFalse(self.app.switch("org", "store-east", False)["changed"])
        self.assert_error("authentication", self.call, "east-clerk", "profile", "old-token", {})
        self.app.switch("org", "store-east", True)
        self.assert_error("authentication", self.call, "east-manager", "profile", "unrevived", {})
        self.signin("east-manager")
        transfer = self.call("east-manager", "view-transfer", "pending-closed", {"transfer": "pending-box"})
        self.assertEqual(transfer["reason"], "registry_disabled")
        stock = self.call("east-manager", "list-stock", "stock-visible", {})
        self.assertEqual([item["code"] for item in stock["items"]], ["item-one", "item-two"])
        self.assertTrue(self.app.inspect()["ok"])

    def test_bad_registry_batch_rolls_back_earlier_records(self):
        initial = self.count("organisations")
        manifest = {
            "organisations": [{"code": "spare-store", "name": "合成门店", "kind": "store"}],
            "members": [{"code": "extra-person", "name": "经办", "org": "spare-store",
                         "role": "issuer", "password": "fixture-extra-person"}],
        }
        self.assert_error("choice", self.app.register, manifest)
        self.assertEqual(self.count("organisations"), initial)
        self.assert_error("not_found", self.app.registry_report, {"org": "spare-store"})
        self.assertTrue(self.app.inspect()["ok"])
