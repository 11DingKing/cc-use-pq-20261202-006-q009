"""通过和柜台相同的业务入口建立可重放的合成名册。"""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from channelguard.demo import roster
from channelguard.service import ChannelService
from channelguard.store import Store
from channelguard.types import Error


class Bench(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)
        self.store = Store(self.path / "source.sqlite3")
        self.store.initialize()
        self.at = 1_800_000_000
        self.key = bytes(range(32))
        self.app = ChannelService(self.store, self.key, lambda: self.at)
        manifest = roster()
        manifest["members"].extend([
            {"code": "east-audit", "org": "store-east", "role": "auditor",
             "name": "东店核查", "password": "east-audit-example"},
            {"code": "west-clerk", "org": "store-west", "role": "clerk",
             "name": "西店经办", "password": "west-clerk-example"},
        ])
        self.app.register(manifest)
        self.passwords = {row["code"]: row["password"] for row in manifest["members"]}
        self.tokens = {}

    def signin(self, person, confirmed=True):
        token = self.app.signin({"principal": person, "password": self.passwords[person]})["session"]
        self.tokens[person] = token
        if confirmed:
            self.recheck(person)
        return token

    def recheck(self, person):
        return self.app.recheck(self.tokens[person], {"password": self.passwords[person]})

    def call(self, person, action, request, body):
        if person not in self.tokens:
            self.signin(person)
        return self.app.call(self.tokens[person], {"action": action, "request": request, "body": body})

    def assert_error(self, code, operation, *args):
        with self.assertRaises(Error) as caught:
            operation(*args)
        self.assertEqual(caught.exception.kind, code)
        return caught.exception

    def count(self, table):
        with self.store.transaction() as db:
            return db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]

    def product(self, code="care-kit"):
        self.call("brand-issuer", "catalogue", f"product-{code}", {"product": code, "name": "合成护理耗材"})

    def licence(self, branch, code=None, start=None, end=None, product="care-kit"):
        code = code or f"lic-{branch}"
        return self.call("brand-issuer", "issue-licence", f"issue-{code}", {
            "licence": code, "store": f"store-{branch}", "product": product,
            "start": self.at if start is None else start,
            "end": self.at + 900 if end is None else end,
        })

    def lot(self, *units, lot="shipment", product="care-kit"):
        result = self.call("brand-issuer", "register-lot", f"register-{lot}", {
            "lot": lot, "product": product, "units": list(units),
        })
        return {value["unit"]: value["tag"] for value in result["labels"]}

    def offer(self, code, branch, *units, expires=None, lot="shipment"):
        body = {"transfer": code, "destination": f"store-{branch}", "units": list(units), "lot": lot}
        if expires is not None:
            body["expires"] = expires
        return self.call("brand-issuer", "offer-transfer", f"offer-{code}", body)

    def receive(self, code, branch, *units, request=None):
        return self.call(f"{branch}-manager", "receive-transfer", request or f"receive-{code}", {
            "transfer": code, "received": list(units),
        })

    def moved(self, *units, branch="east"):
        self.product()
        self.licence(branch)
        tags = self.lot(*units)
        self.offer("parcel", branch, *units)
        self.receive("parcel", branch, *units)
        return tags

    def use(self, tag, number, person="east-clerk", channel="onsite"):
        return self.call(person, "use-label", number, {"tag": tag, "channel": channel})

    def return_request(self, code, *units, expires=None, person="east-manager"):
        data = {"return": code, "lot": "shipment", "units": list(units), "reason": "surplus"}
        if expires is not None:
            data["expires"] = expires
        return self.call(person, "request-return", f"open-{code}", data)

    def return_receive(self, code, *units):
        return self.call("brand-issuer", "receive-return", f"take-{code}", {"return": code, "received": list(units)})
