"""Compatibility policy fixture. Callers verify old archives, encrypt, and own enrollment."""
from dataclasses import dataclass
from uuid import uuid4

from model import Change, Conflict


@dataclass(frozen=True)
class LocalCopy:
    category: str
    slot: int
    local_envelope: bytes


class ManualImport:
    def __init__(self, outbox, enrollment, session_is_current):
        self.outbox = outbox
        self.enrollment = enrollment
        self.session_is_current = session_is_current
        with outbox.db:
            outbox.db.execute("""
                CREATE TABLE IF NOT EXISTS manual_import_copies(
                  vault TEXT NOT NULL, transfer TEXT NOT NULL, category TEXT NOT NULL, slot INTEGER NOT NULL,
                  record TEXT NOT NULL, local_envelope BLOB NOT NULL,
                  PRIMARY KEY(vault,transfer,category,slot), UNIQUE(vault,record)
                )
            """)
            outbox.db.execute("""
                CREATE TABLE IF NOT EXISTS manual_import_adoptions(
                  vault TEXT NOT NULL, record TEXT NOT NULL, device TEXT NOT NULL, operation TEXT NOT NULL,
                  PRIMARY KEY(vault,record),
                  FOREIGN KEY(vault,record) REFERENCES manual_import_copies(vault,record),
                  FOREIGN KEY(vault,device,operation) REFERENCES changes(vault,device,operation)
                )
            """)

    def store_copies(self, vault, transfer, verified_rows):
        if not self.session_is_current(vault):
            raise Conflict("local session expired")
        with self.outbox._transaction():
            for copy in verified_rows:
                if (copy.category not in {"passwords","cards","notes"} or type(copy.slot) is not int
                        or copy.slot < 1 or not isinstance(copy.local_envelope,bytes) or not copy.local_envelope):
                    raise ValueError("invalid verified copy")
                prior = self.outbox.db.execute("""
                    SELECT local_envelope FROM manual_import_copies WHERE vault=? AND transfer=? AND category=? AND slot=?
                """,(vault,transfer,copy.category,copy.slot)).fetchone()
                if prior:
                    if prior != (copy.local_envelope,):
                        raise Conflict("import retry has different verified bytes")
                    continue
                self.outbox.db.execute("INSERT INTO manual_import_copies VALUES(?,?,?,?,?,?)",
                    (vault,transfer,copy.category,copy.slot,str(uuid4()),copy.local_envelope))
            if not self.session_is_current(vault):
                raise Conflict("local session expired")

    def copies(self, vault):
        return self.outbox.db.execute("""
            SELECT record,category,local_envelope FROM manual_import_copies WHERE vault=? ORDER BY rowid
        """,(vault,)).fetchall()

    def adopt(self, vault, device, selected, build_sync_envelope, *, approved=False):
        if not approved or not self.enrollment(vault,device) or not self.session_is_current(vault):
            raise Conflict("explicit approval, session and existing enrollment required")
        records = tuple(selected)
        if not 1 <= len(records) <= 100 or len(set(records)) != len(records):
            raise ValueError("invalid adoption selection")

        with self.outbox._transaction():
            for record in records:
                row = self.outbox.db.execute("""
                    SELECT category,local_envelope FROM manual_import_copies WHERE vault=? AND record=?
                """,(vault,record)).fetchone()
                if row is None:
                    raise Conflict("copy not found in this vault")
                exists = self.outbox.db.execute("""
                    SELECT 1 FROM manual_import_adoptions WHERE vault=? AND record=?
                """,(vault,record)).fetchone()
                if exists:
                    continue
                operation, revision = str(uuid4()), str(uuid4())
                envelope = build_sync_envelope(vault,record,operation,revision,*row)
                self.outbox._apply(vault,device,operation,Change(record,None,"create",envelope), revision_id=revision)
                self.outbox.db.execute("INSERT INTO manual_import_adoptions VALUES(?,?,?,?)",
                    (vault,record,device,operation))
            if not self.enrollment(vault,device) or not self.session_is_current(vault):
                raise Conflict("enrollment or session expired")
