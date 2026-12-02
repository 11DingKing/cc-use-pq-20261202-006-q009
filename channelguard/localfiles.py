"""保护本机密钥、操作会话和标签文件的存取。"""

import os
from pathlib import Path
import secrets
import stat
from tempfile import NamedTemporaryFile

from .types import canonical, fail, parse

LIMIT = 1_048_576


def read(stream, maximum=LIMIT):
    raw = stream.read(maximum + 1)
    if len(raw) > maximum:
        fail("input_limit", "本机输入超过允许大小")
    return raw


def load(path, maximum=LIMIT):
    link = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(link, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            fail("private_file", "只接受当前账户独占的普通文件")
        return read(stream, maximum)


def save(path, raw):
    target = Path(path).absolute()
    prepared = None
    try:
        with NamedTemporaryFile(dir=target.parent, prefix=".channelguard-", delete=False) as stream:
            prepared = Path(stream.name)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(prepared, target, follow_symlinks=False)
        except FileExistsError:
            fail("file_exists", "目的文件已经存在", 409)
    finally:
        if prepared is not None:
            prepared.unlink(missing_ok=True)
    return target


def read_json(path, maximum=LIMIT):
    return parse(load(path, maximum))


def write_json(path, document):
    return save(path, canonical(document).encode())


def create_key(path):
    return save(path, secrets.token_bytes(32))


def key(path):
    blob = load(path, 32)
    if len(blob) != 32:
        fail("invalid_key", "密钥长度不正确")
    return blob
