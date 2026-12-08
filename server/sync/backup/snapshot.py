"""Offline rehearsal helpers for the isolated Sync SQLite database ONLY."""
from contextlib import closing
import hashlib
import hmac
import os
from pathlib import Path
import sqlite3
import tempfile

SCHEMA = {
    "events": ("seq","vault","device","op","revision","body"),
    "receipts": ("vault","device","route","batch","digest","response"),
    "applied": ("vault","device","seq"),
}

def connect_ro(path):
    return sqlite3.connect(path.resolve(strict=True).as_uri()+"?mode=ro", uri=True)

def validate(path):
    with closing(connect_ro(path)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        objects = set(db.execute("SELECT name,type FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'"))
        if objects != {(name,"table") for name in SCHEMA} | {("events_by_vault_seq","index")}:
            raise ValueError("not a standalone sync database")
        for table, expected in SCHEMA.items():
            if tuple(row[1] for row in db.execute(f"PRAGMA table_xinfo({table})")) != expected:
                raise ValueError("unexpected extension of the sync schema")
        if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise ValueError("sync snapshot failed SQLite integrity check")

def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()

def publish(target, writer):
    target = Path(target)
    if not target.is_absolute():
        raise ValueError("use an explicit absolute output path")
    # This server helper relies on POSIX owner-only permissions and directory
    # fsync. Refuse before creating or publishing anything on other platforms.
    if os.name != "posix":
        raise OSError("sync server snapshots require POSIX file and directory durability")
    temporary = tempfile.NamedTemporaryFile(prefix=".sync-", dir=target.parent, delete=False)
    draft = Path(temporary.name)
    temporary.close()
    try:
        version = writer(draft)
        with draft.open("rb") as stream:
            os.fsync(stream.fileno())
        os.link(draft,target)  # exclusive publish, never overwrites an existing workspace
        fd = os.open(target.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return version
    finally:
        draft.unlink(missing_ok=True)

def capture(source, target):
    source = Path(source)
    def write(draft):
        with closing(connect_ro(source)) as incoming, closing(sqlite3.connect(draft)) as output:
            incoming.execute("PRAGMA trusted_schema=OFF")
            incoming.backup(output)
        validate(draft)
        return sha256(draft)
    return publish(target,write)

def restore_verified(archive, sha, target):
    archive = Path(archive)
    if not isinstance(sha,str) or len(sha)!=64 or any(c not in "0123456789abcdef" for c in sha):
        raise ValueError("expected trusted SHA-256 digest")
    def write(draft):
        with archive.open("rb") as source, draft.open("wb") as target_file:
            while chunk := source.read(1024*1024):
                target_file.write(chunk)
        if not hmac.compare_digest(sha256(draft),sha):
            raise ValueError("sync snapshot digest does not match")
        validate(draft)
    publish(target,write)
