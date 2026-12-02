"""入口共用的身份、时间和业务值约束。"""

from dataclasses import dataclass
import hashlib
import json
import re

ID = re.compile(r"[a-z][a-z0-9_-]{2,63}\Z", re.ASCII)
CODE = re.compile(r"[A-Za-z0-9_-]{32,80}\Z", re.ASCII)
HASH = re.compile(r"[a-f0-9]{64}\Z", re.ASCII)
TIME_MAX = 4_102_444_800
SEQUENCE_MAX = 2**63 - 1
PRICE_MAX = 10_000_000
ROLES = {"brand": {"issuer", "auditor"}, "store": {"manager", "clerk", "auditor"}}
CHANNELS = frozenset({"onsite", "online"})


class Error(Exception):
    """提供稳定的业务拒绝和 HTTP 状态。"""

    def __init__(self, kind, message, status):
        super().__init__(message)
        self.kind, self.message, self.status = kind, message, status


def fail(kind, message, status=400):
    raise Error(kind, message, status)


def forbidden():
    fail("forbidden", "当前身份不具备该项权限", 403)


def missing():
    fail("not_found", "没有可访问的记录", 404)


def conflict(kind, message):
    fail(kind, message, 409)


def unauthenticated():
    fail("authentication", "请提供有效的身份凭据", 401)


def object_fields(value, required=(), optional=()):
    if not isinstance(value, dict) or not set(required) <= value.keys() or not value.keys() <= set(required) | set(optional):
        fail("fields", "请求字段不符合接口约定")
    return value


def ident(value, title="编号"):
    if not isinstance(value, str) or not ID.fullmatch(value):
        fail("identifier", f"{title}须为 3 至 64 位的小写编号")
    return value


def integer(value, title="数值", *, lower=0, upper=TIME_MAX):
    if type(value) is not int or not lower <= value <= upper:
        fail("number", f"{title}超出允许范围")
    return value


def selection(value, choices, title):
    if not isinstance(value, str) or value not in choices:
        fail("choice", f"{title}不合法")
    return value


def label(value, title="名称", upper=100):
    if not isinstance(value, str):
        fail("text", f"{title}须为文本")
    value = value.strip()
    if len(value) not in range(1, upper + 1) or any(ord(ch) < 32 or 127 <= ord(ch) < 160 for ch in value):
        fail("text", f"{title}包含无效字符或长度超限")
    try:
        value.encode("utf-8")
    except UnicodeError:
        fail("text", f"{title}编码无效")
    return value


def password(value):
    if not isinstance(value, str):
        fail("password", "口令格式无效")
    try:
        raw = value.encode("utf-8")
    except UnicodeError:
        fail("password", "口令编码无效")
    if not 12 <= len(raw) <= 256 or b"\0" in raw:
        fail("password", "口令须为 12 至 256 字节")
    return raw


def bool_value(value):
    if type(value) is not bool:
        fail("boolean", "需要布尔值")
    return value


def interval(data, now, *, period):
    begin = integer(data["start"], "生效时间", lower=now)
    end = integer(data["end"], "截止时间", lower=begin + 1, upper=min(begin + period, TIME_MAX))
    return begin, end


def secret(value):
    return isinstance(value, str) and CODE.fullmatch(value) is not None


def digest_field(value):
    if not isinstance(value, str) or not HASH.fullmatch(value):
        fail("digest", "摘要须为小写 SHA-256")
    return value


def identifier_list(value, maximum=100):
    if not isinstance(value, list) or not 1 <= len(value) <= maximum:
        fail("list", f"需要 1 至 {maximum} 项编号")
    items = [ident(item) for item in value]
    if len(set(items)) != len(items):
        fail("duplicate", "编号不能重复")
    return items


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def fingerprint(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def parse(raw):
    def pairs(items):
        seen = {}
        for key, value in items:
            if key in seen:
                fail("json", "JSON 不允许重复字段")
            seen[key] = value
        return seen

    def invalid_number(_):
        fail("json", "JSON 不允许非有限数值")

    try:
        output = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=invalid_number)
        canonical(output).encode("utf-8")
        return output
    except (UnicodeError, ValueError, RecursionError):
        fail("json", "输入须为有效的 UTF-8 JSON")


@dataclass(frozen=True)
class Principal:
    """经过认证的人员与其当前所属机构。"""

    code: str
    org: str
    kind: str
    role: str
    session: str
