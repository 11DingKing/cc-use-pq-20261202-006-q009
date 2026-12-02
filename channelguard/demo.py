"""通过回环接口演示专供品的合法流向和回执查核。"""

from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
from threading import Thread
import time

from .service import ChannelService
from .store import Store
from .terminal import Client
from .wire import LocalServer
from .types import fingerprint


def roster():
    orgs = [
        ("demo-brand", "合成品牌", "brand"), ("store-east", "合成东店", "store"),
        ("store-west", "合成西店", "store"),
    ]
    people = [
        ("brand-issuer", "demo-brand", "issuer"), ("brand-audit", "demo-brand", "auditor"),
        ("east-manager", "store-east", "manager"), ("east-clerk", "store-east", "clerk"),
        ("west-manager", "store-west", "manager"), ("west-audit", "store-west", "auditor"),
    ]
    return {
        "organisations": [{"code": code, "name": title, "kind": kind} for code, title, kind in orgs],
        "members": [{"code": code, "org": org, "role": role, "name": "合成经办人 " + code,
                     "password": secrets.token_urlsafe(20)} for code, org, role in people],
    }


def connections(server, people):
    clients = {}
    for row in people:
        password = row["password"]
        client = Client(server.server_port)
        reply = client.post("/session", {"principal": row["code"], "password": password})
        client.token = reply["session"]
        client.post("/recheck", {"password": password})
        clients[row["code"]] = client
    return clients


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def scenario(service, clients, now):
    brand = clients["brand-issuer"]
    auditor = clients["brand-audit"]
    manager, clerk = clients["east-manager"], clients["east-clerk"]
    product = {"product": "demo-package", "name": "仅用于演示的护理耗材"}
    brand.call("catalogue", "demo-register", product)
    for short, shop in (("east", "store-east"), ("west", "store-west")):
        brand.call("issue-licence", "licence-" + short, {
            "licence": "rule-" + short, "store": shop, "product": "demo-package",
            "start": now, "end": now + 1800,
        })
    batch = {"lot": "box-april", "product": "demo-package", "units": ["sample-one", "sample-two", "sample-three"]}
    tags = brand.call("register-lot", "print-first", batch)
    tag_map = {row["unit"]: row["tag"] for row in tags["labels"]}
    brand.call("offer-transfer", "dispatch-east", {
        "transfer": "ship-east", "lot": "box-april", "destination": "store-east",
        "units": ["sample-one", "sample-two"],
    })
    manager.call("receive-transfer", "check-delivery", {"transfer": "ship-east", "received": ["sample-two", "sample-one"]})
    body = {"tag": tag_map["sample-one"], "channel": "onsite"}
    other = clients["west-manager"].call("preview-label", "test-other-store", body)
    require(not other["eligible"] and other["reason"] == "label_unavailable", "跨店校验未隔离")
    online = clerk.call("use-label", "review-online", body | {"channel": "online"})
    require(online == {"accepted": False, "reason": "channel_forbidden"}, "线上请求拒绝不正确")
    local = clerk.call("use-label", "check-in", body)
    require(local["accepted"] and clerk.call("use-label", "check-in", body) == local, "回执重试不稳定")
    manager.call("report-observation", "review-listing", {
        "report": "observed-listing", "product": "demo-package", "reference": fingerprint("合成网页记录"),
        "tag": tag_map["sample-one"], "observed": now,
    })
    finding = auditor.call("resolve-observation", "classify-evidence", {
        "report": "observed-listing", "result": "prior_use_confirmed", "explanation": "记录的使用不晚于观察时点",
    })
    brand.call("offer-transfer", "dispatch-west", {
        "transfer": "ship-west", "lot": "box-april", "destination": "store-west", "units": ["sample-three"],
    })
    hold = brand.call("hold-lot", "recall-batch", {"lot": "box-april", "reason": "合成暂停样本"})
    require(hold["canceled_transfers"] == ["ship-west"], "暂停未回收未收货调拨")
    later = service.verify({"payload": local["payload"], "seal": local["seal"]})
    scan = service.inspect()
    require(later["valid"] and later["status"] == "lot_now_held" and scan["ok"], "历史或库存核对失败")
    return {"evidence": finding["status"], "record": local["receipt"], "historical": later,
            "online_result": online["reason"], "hold": hold, "reconciliation": scan}


def run():
    with TemporaryDirectory(prefix="channelguard-demo-") as folder:
        store = Store(Path(folder) / "demo.sqlite3")
        store.initialize()
        now = int(time.time())
        service = ChannelService(store, secrets.token_bytes(32), lambda: now)
        manifest = roster()
        service.register(manifest)
        with LocalServer(0, service) as server:
            listener = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            listener.start()
            try:
                return scenario(service, connections(server, manifest["members"]), now)
            finally:
                server.shutdown()
                listener.join(timeout=3)
