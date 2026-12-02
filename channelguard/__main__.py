"""本机数据库、登记和回环服务的管理入口。"""

import argparse
import getpass
import logging
import os
from pathlib import Path
import sqlite3
import sys

from . import archive, demo, localfiles
from .service import ChannelService
from .store import Store
from .types import Error, canonical, fail, integer
from .wire import LocalServer


def arguments():
    parser = argparse.ArgumentParser(description="专供品身份与验真服务")
    parser.add_argument("--db", type=Path, default=Path("channelguard.sqlite3"))
    parser.add_argument("--key", type=Path, default=Path("channelguard.signer"))
    actions = parser.add_subparsers(dest="operation", required=True)
    actions.add_parser("init")
    actions.add_parser("create-key")
    actions.add_parser("demo")
    actions.add_parser("inspect")
    actions.add_parser("sweep")
    copy = actions.add_parser("archive", help="创建新的离线对账副本")
    copy.add_argument("target", type=Path)
    verify_copy = actions.add_parser("inspect-archive", help="检查隔离副本")
    verify_copy.add_argument("target", type=Path)
    report = actions.add_parser("registry-report", help="检查机构账号与可用会话")
    report.add_argument("manifest", type=Path)
    registry = actions.add_parser("register", help="导入合法机构和人员")
    registry.add_argument("manifest", type=Path)
    verify = actions.add_parser("verify", help="离线核对已发验真凭据")
    verify.add_argument("receipt", type=Path)
    pack = actions.add_parser("verify-pack", help="核查冻结凭据导出")
    pack.add_argument("receipt", type=Path)
    state = actions.add_parser("status")
    state.add_argument("kind", choices=("org", "member"))
    state.add_argument("code")
    state.add_argument("value", choices=("enable", "disable"))
    reset = actions.add_parser("reset")
    reset.add_argument("person")
    server = actions.add_parser("serve")
    server.add_argument("--port", type=int, default=8081)
    return parser


def admin_reset(service, person):
    if not sys.stdin.isatty():
        fail("needs_terminal", "口令重置需要交互终端")
    value = getpass.getpass("新口令：")
    if value != getpass.getpass("确认新口令："):
        fail("password_mismatch", "两次输入的口令不同")
    return service.reset(person, value)


def start(service, port):
    integer(port, "监听端口", upper=65_535)
    if not service.inspect()["ok"]:
        fail("integrity", "启动前离线对账未通过")
    with LocalServer(port, service) as server:
        print(f"正在监听 http://127.0.0.1:{server.server_port}", file=sys.stderr, flush=True)
        server.serve_forever()


def execute(args):
    operation = args.operation
    if operation == "create-key":
        return {"key": str(localfiles.create_key(args.key))}
    if operation == "demo":
        return demo.run()
    store = Store(args.db)
    if operation == "init":
        store.initialize()
        return {"path": str(store.path)}
    key = localfiles.key(args.key)
    if operation == "archive":
        return archive.create(store, key, args.target)
    if operation == "inspect-archive":
        return archive.inspect(args.target, key)
    service = ChannelService(store, key)
    if operation == "registry-report":
        return service.registry_report(localfiles.read_json(args.manifest))
    if operation == "register":
        return service.register(localfiles.read_json(args.manifest))
    if operation == "status":
        return service.switch(args.kind, args.code, args.value == "enable")
    if operation == "reset":
        return admin_reset(service, args.person)
    if operation in {"verify", "verify-pack"}:
        checker = service.verify if operation == "verify" else service.verify_pack
        return checker(localfiles.read_json(args.receipt))
    if operation == "inspect":
        return service.inspect()
    if operation == "sweep":
        return service.sweep()
    if operation == "serve":
        return start(service, args.port)
    raise RuntimeError("未配置的操作")


def main(argv=None):
    args = arguments().parse_args(argv)
    os.umask(0o077)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    try:
        result = execute(args)
        if result is not None:
            print(canonical(result))
        if (args.operation in {"inspect", "inspect-archive"} and not result["ok"]) or (args.operation in {"verify", "verify-pack"} and not result["valid"]):
            return 3
        return 0
    except Error as err:
        print(canonical({"error": {"code": err.kind, "message": err.message}}), file=sys.stderr)
        return 2
    except (OSError, RuntimeError, sqlite3.Error) as err:
        print(f"本机操作未完成（{type(err).__name__}）", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
