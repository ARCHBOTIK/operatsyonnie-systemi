"""Isolated SQLite device revocation model; requires already verified identities."""
from contextlib import contextmanager


class Denied(RuntimeError):
    pass


def initialize(db):
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript("""
    CREATE TABLE vault (id TEXT PRIMARY KEY NOT NULL, epoch INTEGER NOT NULL CHECK(epoch > 0));
    CREATE TABLE device (
      id TEXT PRIMARY KEY NOT NULL, vault TEXT NOT NULL REFERENCES vault(id),
      public_binding BLOB NOT NULL, role TEXT NOT NULL CHECK(role IN ('owner','member')),
      active INTEGER NOT NULL CHECK(active IN (0,1)), last_contact INTEGER NOT NULL,
      UNIQUE(vault,id)
    );
    CREATE TABLE delivery (
      vault TEXT NOT NULL, device TEXT NOT NULL, epoch INTEGER NOT NULL CHECK(epoch > 0),
      opaque_envelope BLOB NOT NULL CHECK(typeof(opaque_envelope)='blob' AND length(opaque_envelope) > 0),
      PRIMARY KEY(vault,device,epoch),
      FOREIGN KEY(vault,device) REFERENCES device(vault,id)
    );
    CREATE TABLE rotation (
      vault TEXT NOT NULL, epoch INTEGER NOT NULL CHECK(epoch > 1),
      actor TEXT NOT NULL, revoked TEXT NOT NULL, happened_at INTEGER NOT NULL,
      PRIMARY KEY(vault,epoch),
      FOREIGN KEY(vault,actor) REFERENCES device(vault,id),
      FOREIGN KEY(vault,revoked) REFERENCES device(vault,id)
    );
    """)


@contextmanager
def transaction(db):
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.commit()
    except BaseException:
        db.rollback()
        raise


def active_device(db, vault, device, epoch, *, owner=False):
    row = db.execute(
        "SELECT d.role FROM device d JOIN vault v ON v.id=d.vault "
        "WHERE d.vault=? AND d.id=? AND d.active=1 AND v.epoch=?",
        (vault, device, epoch),
    ).fetchone()
    if row is None or (owner and row[0] != "owner"):
        raise Denied("Access unavailable.")


def pull_envelope(db, vault, device, request_epoch):
    with transaction(db):
        active_device(db, vault, device, request_epoch)
        row = db.execute(
            "SELECT opaque_envelope FROM delivery WHERE vault=? AND device=? AND epoch=?",
            (vault, device, request_epoch),
        ).fetchone()
        if row is None:
            raise Denied("Access unavailable.")
        return row[0]


def revoke(db, vault, owner, target, request_epoch, envelopes, now):
    """Atomically switch epoch only when every remaining device has an envelope.

    Input envelopes are opaque test values, not cryptographic proof of a new key.
    All network input and authentic provenance must be verified outside this model.
    """
    with transaction(db):
        active_device(db, vault, owner, request_epoch, owner=True)
        if owner == target:
            raise Denied("Self-revocation requires a separate transfer.")
        active_device(db, vault, target, request_epoch)
        expected = {r[0] for r in db.execute(
            "SELECT id FROM device WHERE vault=? AND active=1 AND id<>?",
            (vault, target),
        )}
        if set(envelopes) != expected or any(
            type(blob) is not bytes or not 1 <= len(blob) <= 16384
            for blob in envelopes.values()
        ):
            raise Denied("Exactly the remaining devices need valid envelopes.")
        new_epoch = request_epoch + 1
        db.execute("UPDATE device SET active=0 WHERE id=? AND vault=?", (target, vault))
        db.executemany("INSERT INTO delivery VALUES(?,?,?,?)", [
            (vault, device, new_epoch, blob) for device, blob in envelopes.items()
        ])
        db.execute("UPDATE vault SET epoch=? WHERE id=?", (new_epoch, vault))
        db.execute("INSERT INTO rotation VALUES(?,?,?,?,?)", (vault, new_epoch, owner, target, now))
        return new_epoch
