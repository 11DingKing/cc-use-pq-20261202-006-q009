"""为柜台使用者提供本机会话和私有标签文件操作。"""

import argparse
from dataclasses import dataclass
import getpass
import http.client
import os
from pathlib import Path
import secrets
import sys

from . import localfiles
from .types import Error, canonical, fail, ident, integer, object_fields, parse, secret
from .wire import BODY_LIMIT


@dataclass(frozen=True)
class SessionFile:
    """同一会话只能用于其本机端口。"""

    owner: str
    token: str
    port: int
    expires: int

    def document(self):
        return {"owner": self.owner, "token": self.token, "port": self.port, "expires": self.expires}


def session_file(path, port):
    raw = localfiles.read_json(path, 4096)
    object_fields(raw, ("owner", "token", "port", "expires"))
    if raw["port"] != port or not secret(raw["token"]):
        fail("wrong_session", "当前端口与会话文件不对应")
    return SessionFile(ident(raw["owner"]), raw["token"], port, integer(raw["expires"], "会话期限"))


class Client:
    """通过回环服务办理，以原编号支持重试。"""

    def __init__(self, port, token=None):
        self.port, self.token = integer(port, "端口", lower=1, upper=65_535), token

    def post(self, path, document):
        body = canonical(document).encode()
        if len(body) > BODY_LIMIT:
            fail("client_size", "操作内容超过接口上限")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=9)
        try:
            connection.request("POST", path, body, headers)
            response = connection.getresponse()
            status = response.status
            if response.headers.get_content_type() != "application/json":
                fail("wire_response", "本机服务返回了未知格式")
            data = parse(localfiles.read(response))
        except (OSError, http.client.HTTPException) as err:
            raise Error("unreachable", "本机服务连接失败，请保留原请求编号重试", 503) from err
        finally:
            connection.close()
        if status == 200 and isinstance(data, dict) and set(data) == {"data"}:
            return data["data"]
        if isinstance(data, dict) and isinstance(data.get("error"), dict):
            error = data["error"]
            if isinstance(error.get("code"), str) and isinstance(error.get("message"), str):
                fail(error["code"], error["message"], status)
        fail("wire_response", "无法解析本机服务响应")

    def call(self, action, request, body):
        return self.post("/call", {"action": action, "request": request, "body": body})


def ask(prompt):
    if not sys.stdin.isatty():
        fail("needs_terminal", "请从交互终端输入口令")
    return getpass.getpass(prompt)


def login(args):
    if args.session.exists() or args.session.is_symlink():
        fail("file_exists", "会话文件已存在", 409)
    person = ident(args.person)
    client = Client(args.port)
    data = client.post("/session", {"principal": person, "password": ask("口令：")})
    if data["principal"] != person or not secret(data["session"]):
        fail("wire_response", "服务未确认所请求的身份")
    record = SessionFile(person, data["session"], client.port, data["expires"])
    try:
        path = localfiles.write_json(args.session, record.document())
    except (Error, OSError):
        try:
            Client(args.port, record.token).call("signout", "terminate-" + secrets.token_hex(8), {})
        except Error:
            pass
        raise
    return {"principal": person, "path": str(path), "expires": record.expires}


def read_body(path):
    if path == "-":
        return parse(localfiles.read(sys.stdin.buffer, BODY_LIMIT))
    return localfiles.read_json(path, BODY_LIMIT)


def options():
    parser = argparse.ArgumentParser(description="专供品验真终端")
    parser.add_argument("--port", type=int, default=8081)
    parser.add_argument("--session", required=True, type=Path)
    modes = parser.add_subparsers(dest="operation", required=True)
    sign = modes.add_parser("login")
    sign.add_argument("person")
    modes.add_parser("recheck")
    modes.add_parser("signout")
    command = modes.add_parser("call")
    command.add_argument("action")
    command.add_argument("request")
    command.add_argument("document")
    issue = modes.add_parser("print-labels", help="生成并另存标签，不在终端显示")
    issue.add_argument("request")
    issue.add_argument("document")
    issue.add_argument("output", type=Path)
    use = modes.add_parser("confirm-use", help="从独占本地标签文件验证当前经营和库存")
    use.add_argument("request")
    use.add_argument("document")
    use.add_argument("output", type=Path)
    evidence = modes.add_parser("save-evidence", help="保存签章凭据，不把内容打印到终端")
    evidence.add_argument("action", choices=("view-receipt", "export-receipts"))
    evidence.add_argument("request")
    evidence.add_argument("document")
    evidence.add_argument("output", type=Path)
    return parser


def exists(path):
    if path.exists() or path.is_symlink():
        fail("file_exists", "输出文件已存在", 409)


def operate(args):
    if args.operation == "login":
        return login(args)
    stored = session_file(args.session, args.port)
    client = Client(args.port, stored.token)
    if args.operation == "recheck":
        return client.post("/recheck", {"password": ask("重新核验口令：")})
    if args.operation == "signout":
        try:
            result = client.call("signout", "logout-" + secrets.token_hex(8), {})
        except Error as err:
            if err.status != 401:
                raise
            result = {"already_inactive": True}
        if session_file(args.session, args.port) == stored:
            args.session.unlink()
        return result
    if args.operation == "print-labels":
        exists(args.output)
        response = client.call("register-lot", args.request, read_body(args.document))
        path = localfiles.write_json(args.output, response)
        return {"lot": response["lot"], "units": len(response["labels"]), "path": str(path)}
    if args.operation == "confirm-use":
        exists(args.output)
        response = client.call("use-label", args.request, read_body(args.document))
        if not response["accepted"]:
            return response
        output = localfiles.write_json(args.output, {"payload": response["payload"], "seal": response["seal"]})
        return {"accepted": True, "receipt": response["receipt"], "path": str(output)}
    if args.operation == "save-evidence":
        exists(args.output)
        response = client.call(args.action, args.request, read_body(args.document))
        body = {"payload": response["payload"], "seal": response["seal"]} if args.action == "view-receipt" else response
        authored = localfiles.write_json(args.output, body)
        return {"action": args.action, "path": str(authored)}
    if args.action == "register-lot":
        fail("private_output", "打印标签必须指定私有输出文件")
    return client.call(args.action, args.request, read_body(args.document))


def main(argv=None):
    args = options().parse_args(argv)
    os.umask(0o077)
    try:
        print(canonical(operate(args)))
        return 0
    except Error as err:
        print(canonical({"error": {"code": err.kind, "message": err.message}}), file=sys.stderr)
        return 2
    except (OSError, KeyError) as err:
        print(f"终端操作未完成（{type(err).__name__}）", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
