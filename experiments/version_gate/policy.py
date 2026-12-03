"""Additive local rollout fixture. All stored envelopes supplied by trusted tests."""
from dataclasses import dataclass
import re
import sqlite3

VERSION = re.compile(r"(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})")

class Refused(ValueError):
    def __init__(self,status,reason):
        super().__init__(reason)
        self.status = status

@dataclass(frozen=True)
class Wire:
    api: int
    payload: int
    epoch: int
    cursor_format: int

class Pilot:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS old_vault(record TEXT PRIMARY KEY, envelope BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS rollout(singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            writes INTEGER NOT NULL CHECK(writes IN (0,1)), epoch INTEGER NOT NULL CHECK(epoch>0));
        INSERT OR IGNORE INTO rollout VALUES(1,0,1);
        """)

    def close(self):
        self.db.close()

    def migrate(self, before_commit=lambda:None):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            version, = self.db.execute("PRAGMA user_version").fetchone()
            if version == 2:
                return
            if version != 0:
                raise Refused(503,"unknown_local_format")
            self.db.execute("""CREATE TABLE sidecar(record TEXT PRIMARY KEY, schema INTEGER NOT NULL,
                epoch INTEGER NOT NULL, envelope BLOB NOT NULL)""")
            self.db.execute("PRAGMA user_version=2")
            before_commit()

    def set_writes(self, enabled):
        with self.db:
            self.db.execute("UPDATE rollout SET writes=? WHERE singleton=1",(int(enabled),))

    def guard(self, client, wire, *, write=False, enrolled=True):
        match = VERSION.fullmatch(client) if isinstance(client,str) else None
        if not match or tuple(int(part) for part in match.groups()) < (1,2,0):
            raise Refused(426,"client_upgrade_required")
        if not enrolled:
            raise Refused(403,"vault_not_authorized")
        if wire.api != 1 or wire.payload != 1:
            raise Refused(422,"unsupported_schema")
        if wire.cursor_format != 1:
            raise Refused(410,"fresh_cursor_required")
        enabled,epoch = self.db.execute("SELECT writes,epoch FROM rollout WHERE singleton=1").fetchone()
        if write and not enabled:
            raise Refused(503,"writes_paused")
        if wire.epoch != epoch:
            raise Refused(409,"key_epoch_mismatch")

    def commit(self, client, wire, record, envelope, *, enrolled=True):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self.guard(client,wire,write=True,enrolled=enrolled)
            version, = self.db.execute("PRAGMA user_version").fetchone()
            if version != 2:
                raise Refused(503,"migration_required")
            self.db.execute("INSERT INTO sidecar VALUES (?,?,?,?)",(record,wire.payload,wire.epoch,envelope))

    def rollback_empty(self):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            version, = self.db.execute("PRAGMA user_version").fetchone()
            if version == 0:
                return
            if version != 2:
                raise Refused(503,"unknown_local_format")
            enabled, = self.db.execute("SELECT writes FROM rollout WHERE singleton=1").fetchone()
            if enabled or self.db.execute("SELECT 1 FROM sidecar LIMIT 1").fetchone():
                raise Refused(409,"stop_writes_and_reconcile_before_rollback")
            self.db.execute("DROP TABLE sidecar")
            self.db.execute("PRAGMA user_version=0")
