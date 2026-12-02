"""SQLite 中的身份、渠道授权、流向事实和凭据。"""

from contextlib import contextmanager
from pathlib import Path
import sqlite3

from .types import Error

VERSION = 1
SCHEMA = """
CREATE TABLE organisations(
 code TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL,
 active INTEGER NOT NULL DEFAULT 1, epoch INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE members(
 code TEXT PRIMARY KEY, org TEXT NOT NULL REFERENCES organisations(code),
 name TEXT NOT NULL, role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
 epoch INTEGER NOT NULL DEFAULT 1, salt BLOB NOT NULL, verifier BLOB NOT NULL
);
CREATE INDEX members_org ON members(org,code);
CREATE TABLE sessions(
 code TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES members(code),
 token_hash TEXT NOT NULL UNIQUE, epoch INTEGER NOT NULL, org_epoch INTEGER NOT NULL,
 start INTEGER NOT NULL, expires INTEGER NOT NULL, rechecked INTEGER, stopped INTEGER
);
CREATE INDEX sessions_owner ON sessions(owner,stopped);
CREATE TABLE attempts(
 code TEXT PRIMARY KEY, start INTEGER NOT NULL, quantity INTEGER NOT NULL, cooldown INTEGER NOT NULL
);
CREATE TABLE products(
 code TEXT PRIMARY KEY, brand TEXT NOT NULL REFERENCES organisations(code),
 name TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX products_brand ON products(brand,code);
CREATE TABLE licences(
 code TEXT PRIMARY KEY, brand TEXT NOT NULL REFERENCES organisations(code),
 store TEXT NOT NULL REFERENCES organisations(code), product TEXT NOT NULL REFERENCES products(code),
 start INTEGER NOT NULL, expires INTEGER NOT NULL CHECK(expires>start), revoked INTEGER
);
CREATE INDEX licence_scope ON licences(store,product,start,expires);
CREATE TABLE lots(
 code TEXT PRIMARY KEY, product TEXT NOT NULL REFERENCES products(code),
 brand TEXT NOT NULL REFERENCES organisations(code), registered INTEGER NOT NULL,
 held INTEGER, hold_reason TEXT
);
CREATE INDEX lots_product ON lots(product,code);
CREATE TABLE units(
 code TEXT PRIMARY KEY, lot TEXT NOT NULL REFERENCES lots(code), tag_hash TEXT NOT NULL UNIQUE,
 holder TEXT NOT NULL REFERENCES organisations(code), state TEXT NOT NULL,
 revision INTEGER NOT NULL DEFAULT 1, transfer TEXT REFERENCES transfers(code), return_id TEXT REFERENCES returns(code), used_at INTEGER
);
CREATE INDEX units_holder ON units(holder,state,code);
CREATE TABLE transfers(
 code TEXT PRIMARY KEY, lot TEXT NOT NULL REFERENCES lots(code),
 source TEXT NOT NULL REFERENCES organisations(code), destination TEXT NOT NULL REFERENCES organisations(code),
 brand TEXT NOT NULL REFERENCES organisations(code), originator TEXT NOT NULL REFERENCES members(code),
 origin_epoch INTEGER NOT NULL, origin_org_epoch INTEGER NOT NULL,
 destination_org_epoch INTEGER NOT NULL, licence TEXT NOT NULL REFERENCES licences(code),
 created INTEGER NOT NULL, expires INTEGER NOT NULL, state TEXT NOT NULL, closed INTEGER, reason TEXT,
 recipient TEXT REFERENCES members(code)
);
CREATE INDEX transfer_destination ON transfers(destination,state,code);
CREATE INDEX transfer_licence ON transfers(licence,state,code);
CREATE TABLE transfer_units(
 transfer TEXT NOT NULL REFERENCES transfers(code), unit TEXT NOT NULL REFERENCES units(code),
 locked_revision INTEGER NOT NULL, PRIMARY KEY(transfer,unit)
);
CREATE TABLE returns(
 code TEXT PRIMARY KEY, brand TEXT NOT NULL REFERENCES organisations(code), store TEXT NOT NULL REFERENCES organisations(code),
 lot TEXT NOT NULL REFERENCES lots(code), requester TEXT NOT NULL REFERENCES members(code),
 member_epoch INTEGER NOT NULL, store_epoch INTEGER NOT NULL, brand_epoch INTEGER NOT NULL,
 created INTEGER NOT NULL, expires INTEGER NOT NULL, state TEXT NOT NULL, reason TEXT NOT NULL,
 closed INTEGER, closure TEXT, recipient TEXT REFERENCES members(code)
);
CREATE INDEX returns_parties ON returns(brand,store,state,code);
CREATE TABLE return_units(
 return_id TEXT NOT NULL REFERENCES returns(code), unit TEXT NOT NULL REFERENCES units(code),
 revision INTEGER NOT NULL, PRIMARY KEY(return_id,unit)
);
CREATE TABLE checks(
 seq INTEGER PRIMARY KEY, issuer TEXT NOT NULL REFERENCES organisations(code),
 holder TEXT NOT NULL REFERENCES organisations(code), unit TEXT NOT NULL REFERENCES units(code),
 operator TEXT NOT NULL REFERENCES members(code), product TEXT NOT NULL REFERENCES products(code),
 licence TEXT NOT NULL REFERENCES licences(code), use_at INTEGER NOT NULL,
 unit_revision INTEGER NOT NULL, payload TEXT NOT NULL, seal TEXT NOT NULL, UNIQUE(unit)
);
CREATE INDEX checks_participants ON checks(holder,seq);
CREATE TABLE observations(
 code TEXT PRIMARY KEY, issuer TEXT NOT NULL REFERENCES organisations(code),
 reporter TEXT NOT NULL REFERENCES members(code), store TEXT NOT NULL REFERENCES organisations(code),
 product TEXT NOT NULL REFERENCES products(code), unit TEXT REFERENCES units(code),
 observed INTEGER NOT NULL, submitted INTEGER NOT NULL, reference TEXT NOT NULL,
 result TEXT, explanation TEXT, reviewer TEXT REFERENCES members(code), decided INTEGER,
 check_seq INTEGER REFERENCES checks(seq)
);
CREATE INDEX observations_queue ON observations(issuer,result,code);
CREATE TABLE activity(
 seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, name TEXT NOT NULL, actor TEXT NOT NULL, subject TEXT NOT NULL,
 details TEXT NOT NULL, audiences TEXT NOT NULL, previous TEXT NOT NULL, hash TEXT NOT NULL UNIQUE
);
CREATE TABLE activity_access(
 org TEXT NOT NULL REFERENCES organisations(code), seq INTEGER NOT NULL REFERENCES activity(seq),
 PRIMARY KEY(org,seq)
);
CREATE TABLE requests(
 principal TEXT NOT NULL REFERENCES members(code), id TEXT NOT NULL, input_hash TEXT NOT NULL,
 result TEXT NOT NULL, PRIMARY KEY(principal,id)
);
CREATE TRIGGER preserve_checks_update BEFORE UPDATE ON checks
BEGIN SELECT RAISE(ABORT,'immutable'); END;
CREATE TRIGGER preserve_checks_delete BEFORE DELETE ON checks
BEGIN SELECT RAISE(ABORT,'immutable'); END;
CREATE TRIGGER preserve_activity_update BEFORE UPDATE ON activity
BEGIN SELECT RAISE(ABORT,'immutable'); END;
CREATE TRIGGER preserve_activity_delete BEFORE DELETE ON activity
BEGIN SELECT RAISE(ABORT,'immutable'); END;
"""


class Store:
    """维护独立读写事务，限制锁等待。"""

    def __init__(self, path, timeout=4):
        self.path = Path(path).resolve()
        self.timeout = timeout

    def connect(self, *, create=False):
        mode = "rwc" if create else "rw"
        db = sqlite3.connect(
            f"{self.path.as_uri()}?mode={mode}", uri=True, timeout=self.timeout, isolation_level=None,
        )
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        return db

    def initialize(self):
        db = self.connect(create=True)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("BEGIN IMMEDIATE")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version not in {0, VERSION}:
                raise RuntimeError("数据库版本不受支持")
            if version == 0:
                statement = ""
                for line in SCHEMA.splitlines(keepends=True):
                    statement += line
                    if sqlite3.complete_statement(statement):
                        db.execute(statement)
                        statement = ""
                if statement.strip():
                    raise RuntimeError("数据库结构意外结束")
                db.execute(f"PRAGMA user_version={VERSION}")
            db.commit()
        finally:
            db.close()

    @contextmanager
    def transaction(self, *, write=False):
        db = self.connect()
        try:
            if db.execute("PRAGMA user_version").fetchone()[0] != VERSION:
                raise RuntimeError("数据库尚未初始化")
            if not write:
                db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db
            db.commit()
        except sqlite3.OperationalError as err:
            if getattr(err, "sqlite_errorcode", 0) & 255 in {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED}:
                raise Error("busy", "数据暂忙，请稍后使用同一请求重试", 503) from err
            raise
        finally:
            db.close()
