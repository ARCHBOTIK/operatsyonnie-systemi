"""Isolated SQLite schema and migration tests; contents are inert bytes."""
from pathlib import Path
import sqlite3
import time
import unittest

SQL = Path(__file__).resolve().parents[2] / "documents/sync/model/sqlite"


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.migrate("001-setup.sql")
        for vault in ("v1", "v2"):
            self.db.execute("INSERT INTO vaults(vault_id,current_epoch) VALUES (?,1)", (vault,))
            self.db.execute("INSERT INTO vault_devices VALUES (?,?,'active')", (vault, "d"))
        self.db.execute("INSERT INTO records VALUES ('v1','r')")
        self.db.commit()

    def migrate(self, name):
        try:
            self.db.executescript((SQL / name).read_text())
        except sqlite3.Error:
            self.db.rollback()
            raise

    def revision(self, rid, seq, envelope=b"synthetic", record="r"):
        self.db.execute("INSERT INTO revisions VALUES ('v1',?,?,?,?,?,1,?)",
                        (record, rid, f"op{seq}", "d", seq, envelope))

    def test_conflict_merge_and_causal_order(self):
        for seq, rid in enumerate(("root", "left", "right", "merged"), 1):
            self.revision(rid, seq)
        for child, parent in (("left", "root"), ("right", "root"), ("merged", "left"), ("merged", "right")):
            self.db.execute("INSERT INTO revision_parents VALUES ('v1','r',?,?)", (child, parent))
        results = self.db.execute("SELECT child_id FROM revision_parents WHERE parent_id='root' ORDER BY child_id")
        self.assertEqual(list(results), [("left",), ("right",)])
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT INTO revision_parents VALUES ('v1','r','root','merged')")

    def test_opaque_delete_and_recreate_are_separate(self):
        self.revision("original", 1)
        self.revision("opaque-marker", 2, b"opaque-test-envelope")
        self.db.execute("INSERT INTO revision_parents VALUES ('v1','r','opaque-marker','original')")
        self.db.execute("INSERT INTO records VALUES ('v1','new-record')")
        self.revision("new", 3, record="new-record")
        self.assertEqual(self.db.execute("SELECT count(*) FROM records").fetchone()[0], 2)
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM records WHERE record_id='r'")
        self.assertEqual(self.db.execute("SELECT count(*) FROM revisions").fetchone()[0], 3)

    def test_cross_vault_ack_and_envelope_validation(self):
        self.revision("root", 1)
        self.db.execute("INSERT INTO device_acks VALUES ('v1','d',1)")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT INTO device_acks VALUES ('v2','d',1)")
        with self.assertRaises(sqlite3.IntegrityError):
            self.revision("bad", 2, b"a" * 262145)
        with self.assertRaises(sqlite3.IntegrityError):
            self.revision("same-sequence", 1)

    def test_migration_round_trip_preserves_data(self):
        self.revision("root", 1)
        self.db.execute("INSERT INTO device_acks VALUES ('v1','d',1)")
        self.db.commit()
        snapshot = {name: list(self.db.execute(f"SELECT * FROM {name}"))
                    for name in ("vaults", "records", "revisions", "vault_devices", "device_acks")}
        self.migrate("002-up.sql")
        self.assertEqual(self.db.execute("PRAGMA user_version").fetchone()[0], 2)
        self.db.execute("INSERT INTO push_receipts VALUES ('v1','d','key',?, ?, ?)",
                        (bytes(32), b"receipt", int(time.time()) + 600))
        self.db.commit()
        with self.assertRaises(sqlite3.IntegrityError):
            self.migrate("002-down.sql")
        self.assertEqual(self.db.execute("PRAGMA user_version").fetchone()[0], 2)
        self.assertEqual(self.db.execute("SELECT count(*) FROM push_receipts").fetchone()[0], 1)
        self.db.execute("UPDATE push_receipts SET expires_at_epoch=1")
        self.db.commit()
        self.migrate("002-down.sql")
        self.assertEqual(self.db.execute("PRAGMA user_version").fetchone()[0], 1)
        for name, rows in snapshot.items():
            self.assertEqual(list(self.db.execute(f"SELECT * FROM {name}")), rows)
        self.assertEqual(list(self.db.execute("PRAGMA foreign_key_check")), [])
        self.migrate("002-up.sql")
        self.assertEqual(self.db.execute("SELECT count(*) FROM revisions").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
