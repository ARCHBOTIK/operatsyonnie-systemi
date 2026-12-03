"""SP-007 local simulation. The trusted database must not be in client backups."""
from contextlib import closing
from pathlib import Path
import sqlite3
import struct
from uuid import UUID


class ReservationBlocked(RuntimeError):
    """Stop encrypting with the underlying epoch; never infer or reset counters."""


_SCHEMA = """
CREATE TABLE epoch (
    id TEXT NOT NULL PRIMARY KEY,
    budget INTEGER NOT NULL CHECK(budget BETWEEN 1 AND 4294967295),
    used INTEGER NOT NULL CHECK(used BETWEEN 0 AND budget)
) STRICT;
CREATE TABLE writer (
    epoch TEXT NOT NULL REFERENCES epoch(id),
    slot INTEGER NOT NULL CHECK(slot BETWEEN 1 AND 4294967295),
    counter INTEGER NOT NULL CHECK(counter BETWEEN 0 AND 4294967295),
    PRIMARY KEY (epoch, slot)
) STRICT;
"""


def _connect(path):
    # Opening existing state only: a missing database is not a blank one.
    db = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=rw", uri=True,
                         isolation_level=None, timeout=15)
    try:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA foreign_keys=ON")
        return db
    except Exception:
        db.close()
        raise


def initialize_fixture(path, epoch, slots, budget):
    """Fresh, isolated test database only. Never called by reserve()."""
    epoch = str(UUID(str(epoch)))
    with open(path, "xb"):
        pass
    with closing(_connect(path)) as db:
        db.executescript(_SCHEMA)
        db.execute("BEGIN IMMEDIATE")
        db.execute("INSERT INTO epoch VALUES (?, ?, 0)", (epoch, budget))
        db.executemany("INSERT INTO writer VALUES (?, ?, 0)", [(epoch, s) for s in slots])
        db.commit()


class NonceLedger:
    def __init__(self, client, trusted, epoch):
        self.client = Path(client).resolve()
        self.trusted = Path(trusted).resolve()
        self.epoch = str(UUID(str(epoch)))
        try:
            if self.client.samefile(self.trusted):
                raise ReservationBlocked("Client journal and trusted state must be distinct.")
        except OSError as exc:
            raise ReservationBlocked("Required reservation state is missing.") from exc

    def _value(self, db, slot):
        row = db.execute(
            "SELECT budget, used, counter FROM epoch JOIN writer ON epoch.id = writer.epoch "
            "WHERE epoch.id = ? AND writer.slot = ?", (self.epoch, slot),
        ).fetchone()
        if row is None:
            raise ReservationBlocked("Epoch or writer is not enrolled.")
        return row

    def _advance(self, db, slot):
        db.execute("UPDATE epoch SET used = used + 1 WHERE id = ?", (self.epoch,))
        db.execute("UPDATE writer SET counter = counter + 1 WHERE epoch = ? AND slot = ?",
                   (self.epoch, slot))

    def _commit_client(self, db):
        db.commit()

    def reserve(self, slot):
        if type(slot) is not int or not 1 <= slot <= 0xFFFFFFFF:
            raise ReservationBlocked("Invalid writer slot.")
        try:
            with closing(_connect(self.client)) as client, closing(_connect(self.trusted)) as trusted:
                client.execute("BEGIN IMMEDIATE")
                trusted.execute("BEGIN IMMEDIATE")
                local_value = self._value(client, slot)
                if local_value != self._value(trusted, slot):
                    raise ReservationBlocked("Reservation state disagrees; do not encrypt.")
                budget, used, counter = local_value
                if used >= budget or counter >= 0xFFFFFFFF:
                    raise ReservationBlocked("Epoch budget exhausted.")
                self._advance(trusted, slot)
                trusted.commit()  # A crash from here on must not make the number reusable.
                self._advance(client, slot)
                self._commit_client(client)
                return struct.pack(">IQ", slot, counter + 1)
        except (sqlite3.Error, OSError) as exc:
            raise ReservationBlocked("Reservation state is not available.") from exc
