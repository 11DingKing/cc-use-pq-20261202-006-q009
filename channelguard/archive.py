"""输出独占离线审计副本，并对其归属完整性重新检查。"""

from contextlib import closing
from hashlib import sha256
import os
from pathlib import Path
import sqlite3
import stat
from tempfile import NamedTemporaryFile
import time

from . import reconcile
from .store import VERSION
from .types import fail

MAX_DURATION = 18


def copy(source, target):
    began = time.monotonic()

    def check_time(status, remaining, total):
        if time.monotonic() - began > MAX_DURATION:
            fail("copy_timeout", "数据库繁忙，未能完成隔离副本", 503)

    with closing(sqlite3.connect(target)) as writable:
        source.backup(writable, pages=128, progress=check_time, sleep=0.05)
        if writable.execute("PRAGMA journal_mode=DELETE").fetchone()[0] != "delete":
            fail("copy_journal", "无法生成自包含的数据库副本")


def fingerprint(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or before.st_mode & 0o077:
            fail("private_file", "只能复核当前账户独占的副本")
        wanted = sha256()
        count = 0
        for block in iter(lambda: stream.read(1 << 20), b""):
            wanted.update(block)
            count += len(block)
        after = os.fstat(stream.fileno())
        if count != before.st_size or after.st_mtime_ns != before.st_mtime_ns:
            fail("copy_changed", "核验期间副本发生变化", 409)
    return wanted.hexdigest(), before


def inspect(path, key):
    selected = Path(path).absolute()
    checksum, initial = fingerprint(selected)
    with closing(sqlite3.connect(f"{selected.as_uri()}?mode=ro&immutable=1", uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version != VERSION:
            fail("copy_schema", "副本结构版本不受支持")
        audit = reconcile.inspect(db, key)
    current = selected.stat(follow_symlinks=False)
    if (current.st_dev, current.st_ino, current.st_mtime_ns, current.st_size) != (
        initial.st_dev, initial.st_ino, initial.st_mtime_ns, initial.st_size,
    ):
        fail("copy_changed", "核验中的文件已被替换", 409)
    return audit | {"sha256": checksum, "size": initial.st_size}


def create(store, key, path):
    target = Path(path).absolute()
    if target.exists() or target.is_symlink():
        fail("file_exists", "副本目标已经存在", 409)
    with NamedTemporaryFile(dir=target.parent, prefix=".channel-audit-", delete=False) as physical:
        staging = Path(physical.name)
    try:
        with closing(store.connect()) as source:
            copy(source, staging)
        document = inspect(staging, key)
        if not document["ok"]:
            fail("copy_integrity", "副本未通过业务对账")
        with staging.open("rb") as file:
            os.fsync(file.fileno())
        try:
            os.link(staging, target)
        except FileExistsError:
            fail("file_exists", "副本目标已经存在", 409)
        return document | {"path": str(target)}
    finally:
        staging.unlink(missing_ok=True)
