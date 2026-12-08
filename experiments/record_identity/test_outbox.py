from contextlib import closing
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from model import Change, DDL, Model
from outbox import Outbox

class OutboxTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "client.db"

    def open(self):
        client = Outbox(self.path)
        self.addCleanup(client.close)
        return client

    def test_real_process_exit_between_commit_and_send(self):
        result = subprocess.run([sys.executable, "-c", """
import os, sys
from model import Change
from outbox import Outbox
o=Outbox(sys.argv[1])
o.apply("v","d","op",Change("r",None,"create",b"sealed"))
os._exit(37)
""", str(self.path)], check=False, cwd=Path(__file__).parent)
        self.assertEqual(result.returncode, 37)
        client = self.open()
        self.assertEqual(client.usage(), (1, 6))
        self.assertEqual(client.db.execute("SELECT COUNT(*) FROM records").fetchone(), (1,))
        operation, record, revision, parent, kind, version, envelope = client.pending("v", "d")[0]
        self.assertEqual((operation, record, envelope), ("op", "r", b"sealed"))
        client.acknowledge("v", "d", [(operation, revision)])
        client.acknowledge("v", "d", [(operation, revision)])
        self.assertEqual(client.usage(), (0, 0))

    def test_quota_rolls_back_record_revision_and_pending(self):
        client = self.open()
        with client.db:
            client.db.execute("UPDATE outbox_limits SET max_bytes=7,max_count=2")
        client.apply("v", "d", "first", Change("r1",None,"create",b"1234"))
        with self.assertRaisesRegex(sqlite3.IntegrityError, "outbox limit"):
            client.apply("v","d","second",Change("r2",None,"create",b"1234"))
        client.apply("v","d","third",Change("r3",None,"create",b"1"))
        with self.assertRaisesRegex(sqlite3.IntegrityError, "outbox limit"):
            client.apply("v","d","fourth",Change("r4",None,"create",b"1"))
        self.assertEqual(client.usage(), (2, 5))
        self.assertEqual(client.db.execute("SELECT record FROM records ORDER BY record").fetchall(),
                         [("r1",), ("r3",)])

    def test_resend_without_ack_uses_same_packet(self):
        client = self.open()
        change = Change("r",None,"create",b"sealed")
        local = client.apply("v","d","op",change)
        receiver = Model()
        self.addCleanup(receiver.close)
        results = []
        for _ in range(20):
            op, rec, _, parent, kind, version, envelope = client.pending("v","d")[0]
            results.append(receiver.apply("v","d",op,Change(rec,parent,kind,envelope,version)))
        self.assertEqual(len(set(results)), 1)
        self.assertEqual(receiver.db.execute("SELECT COUNT(*) FROM changes").fetchone(), (1,))
        client.acknowledge("v","d",[("op",local)])
        self.assertEqual(client.apply("v","d","op",change),local)
        self.assertEqual(client.pending("v","d"), [])

    def test_bad_receipt_rolls_back_batch_and_journal_is_immutable(self):
        client = self.open()
        local = client.apply("v","d","op",Change("r",None,"create",b"sealed"))
        with self.assertRaises(ValueError):
            client.acknowledge("other","d",[("op",local)])
        with self.assertRaises(ValueError):
            client.acknowledge("v","d",[("op",local),("missing","unknown")])
        self.assertEqual(client.usage(), (1, 6))
        with self.assertRaises(sqlite3.IntegrityError):
            client.db.execute("UPDATE changes SET envelope=X'00'")
        client.db.rollback()

    def test_upgrade_queues_existing_journal_once(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript(DDL)
            db.execute("INSERT INTO records VALUES('v','r','rev')")
            db.execute("INSERT INTO changes VALUES('v','d','op','r','rev',NULL,'create',1,X'FF')")
        client = self.open()
        self.assertEqual(client.pending("v","d")[0][-1], b"\xff")
        self.assertEqual(self.open().usage(), (1,1))
