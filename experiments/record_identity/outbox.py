"""Persistent SP-014 prototype. No networking or credential handling."""
from contextlib import contextmanager
from pathlib import Path
import sqlite3

from model import DDL, Model

MIGRATION = (Path(__file__).parent / "migrations" / "014-outbox.sql").read_text(encoding="utf-8")

class Outbox(Model):
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        try:
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.execute("PRAGMA synchronous=FULL")
            with self._transaction():
                version, = self.db.execute("PRAGMA user_version").fetchone()
                if version == 0:
                    exists = self.db.execute(
                        "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='changes'"
                    ).fetchone()
                    scripts = (MIGRATION,) if exists else (DDL, MIGRATION)
                    for script in scripts:
                        pending = ""
                        for line in script.splitlines(keepends=True):
                            pending += line
                            if sqlite3.complete_statement(pending):
                                self.db.execute(pending)
                                pending = ""
                        if pending.strip():
                            raise ValueError("incomplete schema statement")
                elif version != 14:
                    raise ValueError("unsupported schema version")
        except BaseException:
            self.db.close()
            raise

    @contextmanager
    def _transaction(self):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            yield

    def apply(self, vault, device, operation, change):
        with self._transaction():
            return self._apply(vault, device, operation, change)

    def pending(self, vault, device, limit=100):
        if type(limit) is not int or not 1 <= limit <= 500:
            raise ValueError("invalid batch size")
        return self.db.execute(
            "SELECT p.operation,c.record,c.revision,c.parent,c.kind,c.version,c.envelope "
            "FROM outbox_pending p JOIN changes c USING (vault,device,operation) "
            "WHERE p.vault=? AND p.device=? ORDER BY p.sequence LIMIT ?", (vault,device,limit)
        ).fetchall()

    def acknowledge(self, vault, device, receipts):
        """Caller has authenticated and bound receipts to this vault/device."""
        receipts = tuple(receipts)
        if not 1 <= len(receipts) <= 500:
            raise ValueError("invalid receipt batch size")
        with self._transaction():
            for operation, revision in receipts:
                known = self.db.execute(
                    "SELECT revision FROM changes WHERE vault=? AND device=? AND operation=?",
                    (vault,device,operation)
                ).fetchone()
                if known != (revision,):
                    raise ValueError("receipt does not match local revision")
                self.db.execute("DELETE FROM outbox_pending WHERE vault=? AND device=? AND operation=?",
                                (vault,device,operation))

    def usage(self):
        return self.db.execute("SELECT queued_count,queued_bytes FROM outbox_limits").fetchone()
