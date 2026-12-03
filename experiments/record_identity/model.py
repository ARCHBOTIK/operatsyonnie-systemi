"""Isolated local model. Callers must supply authorized vault/device IDs and opaque envelopes."""
from dataclasses import dataclass
import sqlite3
from uuid import uuid4

SCHEMA_VERSION = 1
CATEGORIES = frozenset({"passwords", "cards", "notes"})
KINDS = frozenset({"create", "edit", "favorite", "move"})

DDL = """
PRAGMA foreign_keys = ON;
CREATE TABLE records(
  vault TEXT NOT NULL, record TEXT NOT NULL, head TEXT NOT NULL,
  PRIMARY KEY(vault, record)
);
CREATE TABLE changes(
  vault TEXT NOT NULL, device TEXT NOT NULL, operation TEXT NOT NULL,
  record TEXT NOT NULL, revision TEXT NOT NULL, parent TEXT,
  kind TEXT NOT NULL, version INTEGER NOT NULL, envelope BLOB NOT NULL,
  PRIMARY KEY(vault, device, operation),
  UNIQUE(vault, record, revision),
  FOREIGN KEY(vault, record) REFERENCES records(vault, record),
  FOREIGN KEY(vault, record, parent) REFERENCES changes(vault, record, revision)
);
CREATE TABLE legacy_ids(
  vault TEXT NOT NULL, origin TEXT NOT NULL, category TEXT NOT NULL,
  legacy_id INTEGER NOT NULL, record TEXT NOT NULL, operation TEXT NOT NULL,
  initial_device TEXT NOT NULL,
  PRIMARY KEY(vault, origin, category, legacy_id),
  FOREIGN KEY(vault, record) REFERENCES records(vault, record),
  FOREIGN KEY(vault, initial_device, operation) REFERENCES changes(vault, device, operation)
);
"""

class Conflict(ValueError):
    """Must resolve against the latest known revision; never blindly overwrite."""

@dataclass(frozen=True)
class Change:
    record: str
    parent: str | None
    kind: str
    envelope: bytes
    version: int = SCHEMA_VERSION

class Model:
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.db.executescript(DDL)

    def close(self):
        self.db.close()

    def apply(self, vault: str, device: str, operation: str, change: Change) -> str:
        with self.db:
            return self._apply(vault, device, operation, change)

    def _apply(self, vault, device, operation, change, *, revision_id=None):
        if (change.version != SCHEMA_VERSION or change.kind not in KINDS or not
                isinstance(change.envelope, bytes) or not change.envelope):
            raise ValueError("unsupported operation")
        prior = self.db.execute(
            "SELECT record,parent,kind,envelope,version,revision FROM changes "
            "WHERE vault=? AND device=? AND operation=?",
            (vault, device, operation),
        ).fetchone()
        payload = (change.record, change.parent, change.kind, change.envelope, change.version)
        if prior is not None:
            if prior[:-1] != payload or (revision_id is not None and prior[-1] != revision_id):
                raise Conflict("operation identity already assigned to a different change")
            return prior[-1]

        current = self.db.execute(
            "SELECT head FROM records WHERE vault=? AND record=?", (vault, change.record)
        ).fetchone()
        if change.kind == "create":
            if current is not None or change.parent is not None:
                raise Conflict("record already exists or create has a parent")
        elif current is None or current[0] != change.parent:
            raise Conflict("record revision no longer current")

        revision = revision_id if revision_id is not None else str(uuid4())
        if current is None:
            self.db.execute("INSERT INTO records VALUES (?,?,?)", (vault, change.record, revision))
        self.db.execute("INSERT INTO changes VALUES (?,?,?,?,?,?,?,?,?)", (
            vault, device, operation, change.record, revision, change.parent,
            change.kind, change.version, change.envelope,
        ))
        self.db.execute("UPDATE records SET head=? WHERE vault=? AND record=?",
                        (revision, vault, change.record))
        return revision

    def migrate(self, vault: str, device: str, origin: str, rows):
        """Freeze one staging origin; the portable snapshot bytes are not mutated.
        A retry uses the same opaque envelopes, including any previous encryption nonce.
        """
        mapped = []
        # Explicit transaction covers lookup, mapping and change, even on a read-first retry.
        with self.db:
            self.db.execute("BEGIN")
            for category, legacy_id, envelope in rows:
                if category not in CATEGORIES or type(legacy_id) is not int or legacy_id <= 0:
                    raise ValueError("invalid legacy identity")
                existing = self.db.execute(
                    "SELECT record,operation,initial_device FROM legacy_ids "
                    "WHERE vault=? AND origin=? AND category=? AND legacy_id=?",
                    (vault, origin, category, legacy_id),
                ).fetchone()
                if existing is None:
                    record, operation = str(uuid4()), str(uuid4())
                    self._apply(vault, device, operation, Change(record, None, "create", envelope))
                    self.db.execute("INSERT INTO legacy_ids VALUES (?,?,?,?,?,?,?)", (
                        vault, origin, category, legacy_id, record, operation, device,
                    ))
                else:
                    record, operation, initial_device = existing
                    self._apply(vault, initial_device, operation, Change(record, None, "create", envelope))
                mapped.append(record)
        return mapped
