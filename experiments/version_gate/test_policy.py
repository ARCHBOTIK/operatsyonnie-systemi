from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

from policy import Pilot, Refused, Wire


class CompatibilityChecks(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "copy.db"
        self.model = Pilot(self.path)
        self.addCleanup(self.model.close)
        with self.model.db:
            self.model.db.execute("INSERT INTO old_vault VALUES('r',X'1234')")
        self.wire = Wire(1,1,1,1)

    def test_old_client_gets_upgrade_before_write(self):
        self.model.migrate()
        self.model.set_writes(True)
        with self.assertRaises(Refused) as refused:
            self.model.commit("1.1.9",self.wire,"future",b"fixture")
        self.assertEqual(refused.exception.status,426)
        self.assertEqual(self.model.db.execute("SELECT * FROM sidecar").fetchall(),[])
        self.assertEqual(self.model.db.execute("SELECT envelope FROM old_vault").fetchone(),(b"\x12\x34",))

    def test_versions_and_membership_are_independent(self):
        for wire,status in [(Wire(2,1,1,1),422),(Wire(1,2,1,1),422),(Wire(1,1,2,1),409),(Wire(1,1,1,2),410)]:
            with self.assertRaises(Refused) as refused:
                self.model.guard("1.2.0",wire)
            self.assertEqual(refused.exception.status,status)
        with self.assertRaises(Refused) as refused:
            self.model.guard("1.2.0",self.wire,enrolled=False)
        self.assertEqual(refused.exception.status,403)

    def test_additive_migration_idempotence_and_compatible_client(self):
        self.model.migrate()
        self.model.migrate()
        self.model.set_writes(True)
        self.model.commit("1.2.0",self.wire,"new",b"opaque")
        self.assertEqual(self.model.db.execute("SELECT envelope FROM sidecar").fetchone(),(b"opaque",))
        self.assertEqual(self.model.db.execute("SELECT envelope FROM old_vault").fetchone(),(b"\x12\x34",))

    def test_partial_migration_rollback_and_retry_on_copy(self):
        def fail():
            raise OSError("fixture write interrupted")
        with self.assertRaises(OSError):
            self.model.migrate(fail)
        self.assertEqual(self.model.db.execute("PRAGMA user_version").fetchone(),(0,))
        self.assertIsNone(self.model.db.execute("SELECT 1 FROM sqlite_schema WHERE name='sidecar'").fetchone())
        self.model.migrate()
        self.model.rollback_empty()
        with closing(sqlite3.connect(self.path)) as reopened:
            self.assertEqual(reopened.execute("SELECT envelope FROM old_vault").fetchone(),(b"\x12\x34",))

    def test_disabling_flags_keeps_committed_data_and_refuses_destructive_down(self):
        self.model.migrate()
        self.model.set_writes(True)
        self.model.commit("1.2.0",self.wire,"new",b"opaque")
        self.model.set_writes(False)
        with self.assertRaises(Refused):
            self.model.commit("1.2.0",self.wire,"late",b"opaque")
        with self.assertRaises(Refused):
            self.model.rollback_empty()
        self.assertEqual(self.model.db.execute("SELECT record FROM sidecar").fetchall(),[("new",)])
