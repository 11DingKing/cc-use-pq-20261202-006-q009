"""将登录、经营状态变化和库存回执保存在一致边界。"""

from dataclasses import dataclass
from functools import partial
import json
import time

from . import checks, evidence, identity, inventory, journal, policy, reconcile, reportpack, returns, transfer, views, workloads
from .types import canonical, conflict, fail, fingerprint, ident, integer, object_fields, unauthenticated


@dataclass(frozen=True)
class Route:
    operation: object
    write: bool = False
    replay: bool = False
    keyed: bool = False


def cancel_licence(db, now, who, data):
    data = policy.stop(db, now, who, data)
    canceled = transfer.cancel_selected(db, now, "licence=?", (data["code"],), who.code, "licence_revoked")
    return data | {"canceled_transfers": canceled}


def cancel_product(db, now, who, data):
    answer = policy.switch_product(db, now, who, data)
    if answer["active"]:
        return answer
    return answer | {"canceled_transfers": transfer.cancel_selected(
        db, now, "lot IN(SELECT code FROM lots WHERE product=?)", (answer["product"],), who.code, "product_disabled",
    )}


def hold_lot(db, now, who, data):
    answer = inventory.hold(db, now, who, data)
    canceled = transfer.cancel_selected(db, now, "lot=?", (answer["lot"],), who.code, "lot_held")
    return answer | {"canceled_transfers": canceled}


ROUTES = {
    "profile": Route(identity.profile),
    "list-sessions": Route(identity.sessions),
    "retire-session": Route(identity.retire, True),
    "signout": Route(identity.signout, True),
    "catalogue": Route(policy.catalogue, True, True),
    "issue-licence": Route(policy.issue, True, True),
    "stop-licence": Route(cancel_licence, True, True),
    "switch-product": Route(cancel_product, True, True),
    "register-lot": Route(inventory.register, True, keyed=True),
    "hold-lot": Route(hold_lot, True, True),
    "offer-transfer": Route(transfer.offer, True, True),
    "receive-transfer": Route(transfer.receipt, True, True),
    "cancel-transfer": Route(transfer.cancel, True, True),
    "preview-label": Route(checks.preview),
    "use-label": Route(checks.use, True, True, True),
    "view-receipt": Route(checks.view),
    "list-receipts": Route(checks.listing),
    "view-unit": Route(views.unit),
    "list-stock": Route(views.stock),
    "list-transfers": Route(views.moves),
    "view-transfer": Route(views.transfer_detail),
    "request-return": Route(returns.request, True, True),
    "receive-return": Route(returns.accept, True, True),
    "cancel-return": Route(returns.cancel, True, True),
    "view-return": Route(returns.one),
    "list-returns": Route(returns.listing),
    "list-licences": Route(views.licences),
    "view-journal": Route(journal.visible),
    "export-receipts": Route(reportpack.make, True, True, True),
    "unit-timeline": Route(views.timeline),
    "report-observation": Route(evidence.report, True, True),
    "resolve-observation": Route(evidence.conclude, True, True),
    "view-observation": Route(evidence.view),
    "list-observations": Route(evidence.queue),
    "blocked-stock": Route(workloads.stalled_stock),
    "expiring-licences": Route(workloads.expiring),
}


class ChannelService:
    """所有状态相关读取都以处理事务的时间为准。"""

    def __init__(self, store, key, clock=time.time):
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError("核验密钥必须是 32 字节")
        self.store, self.key, self.clock = store, key, clock

    def now(self):
        return integer(int(self.clock()), "服务器时刻")

    @staticmethod
    def result(item):
        value, error = item
        if error == "cooldown":
            fail("signin_limited", "身份核验暂缓，请稍后再试", 429)
        if error:
            unauthenticated()
        return value

    def signin(self, data):
        with self.store.transaction(write=True) as db:
            outcome = identity.signin(db, self.now(), data)
        return self.result(outcome)

    def recheck(self, token, data):
        with self.store.transaction(write=True) as db:
            now = self.now()
            operator = identity.resolve(db, now, token)
            outcome = identity.renew(db, now, operator, data)
        return self.result(outcome)

    def call(self, token, document):
        object_fields(document, ("action", "request", "body"))
        name = ident(document["action"], "操作")
        number = ident(document["request"], "请求编号")
        args = document["body"]
        if not isinstance(args, dict):
            fail("fields", "操作正文须为对象")
        route = ROUTES.get(name)
        if route is None:
            fail("action", "未知业务操作")
        operation = partial(route.operation, key=self.key) if route.keyed else route.operation
        with self.store.transaction(write=route.write) as db:
            at = self.now()
            who = identity.resolve(db, at, token)
            if not route.replay:
                return operation(db, at, who, args)
            stable = fingerprint({"action": name, "body": args})
            earlier = db.execute(
                "SELECT * FROM requests WHERE principal=? AND id=?", (who.code, number),
            ).fetchone()
            if earlier:
                if earlier["input_hash"] != stable:
                    conflict("request_reused", "请求编号已用于不同操作")
                return json.loads(earlier["result"])
            result = operation(db, at, who, args)
            db.execute("INSERT INTO requests VALUES(?,?,?,?)", (who.code, number, stable, canonical(result)))
            return result

    def register(self, data):
        with self.store.transaction(write=True) as db:
            return identity.load_registry(db, self.now(), data)

    def switch(self, mode, code, active):
        with self.store.transaction(write=True) as db:
            now = self.now()
            result = identity.toggle(db, now, mode, code, active)
            canceled = []
            if result["changed"] and not active:
                if mode == "org":
                    condition, values = "(source=? OR destination=?)", (code, code)
                else:
                    condition, values = "originator=?", (code,)
                canceled = transfer.cancel_selected(db, now, condition, values, "registry", "registry_disabled")
            reclaimed = []
            if result["changed"] and not active:
                limit = "(brand=? OR store=?)" if mode == "org" else "requester=?"
                values = (code, code) if mode == "org" else (code,)
                reclaimed = returns.cancel_selected(db, now, limit, values, "registry_disabled")
            return result | {"canceled_transfers": canceled, "canceled_returns": reclaimed}

    def reset(self, code, typed):
        with self.store.transaction(write=True) as db:
            now = self.now()
            outcome = identity.reset(db, now, code, typed)
            canceled = transfer.cancel_selected(db, now, "originator=?", (code,), "registry", "identity_reset")
            reclaimed = returns.cancel_selected(db, now, "requester=?", (code,), "identity_reset")
            return outcome | {"canceled_transfers": canceled, "canceled_returns": reclaimed}

    def sweep(self):
        with self.store.transaction(write=True) as db:
            at = self.now()
            return {
                "canceled_returns": returns.cancel_selected(db, at, "expires<=?", (at,), "expired"),
                "attempts_removed": identity.clean(db, at),
                "canceled_transfers": transfer.cancel_selected(db, at, "expires<=?", (at,), "registry", "expired"),
            }

    def verify(self, data):
        with self.store.transaction() as db:
            return checks.verify(db, data, self.key)

    def inspect(self):
        with self.store.transaction() as db:
            return reconcile.inspect(db, self.key)

    def registry_report(self, data):
        with self.store.transaction() as db:
            return identity.report(db, self.now(), data)

    def verify_pack(self, data):
        with self.store.transaction() as db:
            return reportpack.verify(db, data, self.key)
