from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import unittest

from nonce_ledger import NonceLedger, ReservationBlocked, initialize_fixture

EPOCH = "10000000-0000-4000-8000-000000000001"
NEW_EPOCH = "10000000-0000-4000-8000-000000000002"


class LedgerTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.client, self.anchor = (self.root / name for name in ("local.db", "anchor.db"))
        for file in (self.client, self.anchor):
            initialize_fixture(file, EPOCH, [13, 14], 300)

    def ledger(self):
        return NonceLedger(self.client, self.anchor, EPOCH)

    def test_normal_process_restart(self):
        self.assertEqual(self.ledger().reserve(13), struct.pack(">IQ", 13, 1))
        script = "from nonce_ledger import NonceLedger;import sys;print(NonceLedger(*sys.argv[1:]).reserve(13).hex())"
        out = subprocess.check_output(
            [sys.executable, "-B", "-c", script, str(self.client), str(self.anchor), EPOCH],
            cwd=Path(__file__).parent, text=True,
        )
        self.assertEqual(out.strip(), struct.pack(">IQ", 13, 2).hex())

    def test_parallel_process_local_connections_across_writers(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            result = set(pool.map(lambda i: self.ledger().reserve(13 + i % 2), range(240)))
        self.assertEqual(len(result), 240)
        self.assertEqual({struct.unpack(">IQ", n)[1] for n in result}, set(range(1, 121)))

    def test_shared_budget_across_writers(self):
        for slot in (13, 14):
            for _ in range(150):
                self.ledger().reserve(slot)
        with self.assertRaises(ReservationBlocked):
            self.ledger().reserve(13)

    def test_older_local_copy_guard(self):
        snapshot = self.root / "old.db"
        shutil.copyfile(self.client, snapshot)
        self.ledger().reserve(13)
        shutil.copyfile(snapshot, self.client)
        with self.assertRaisesRegex(ReservationBlocked, "disagrees"):
            self.ledger().reserve(14)

    def test_process_crash_after_anchor_commit_fails_closed(self):
        script = """
import os,sys
from nonce_ledger import NonceLedger
class Interrupted(NonceLedger):
    def _commit_client(self, db):
        os._exit(37)
Interrupted(*sys.argv[1:]).reserve(13)
"""
        result = subprocess.run(
            [sys.executable, "-B", "-c", script, str(self.client), str(self.anchor), EPOCH],
            cwd=Path(__file__).parent, check=False,
        )
        self.assertEqual(result.returncode, 37)
        with self.assertRaisesRegex(ReservationBlocked, "disagrees"):
            self.ledger().reserve(13)
        for file in (self.root / "rotated-local.db", self.root / "rotated-anchor.db"):
            initialize_fixture(file, NEW_EPOCH, [13], 10)
        rotated = NonceLedger(self.root / "rotated-local.db", self.root / "rotated-anchor.db", NEW_EPOCH)
        # Counter reuse is valid only with a fresh independent AES key, not proved by the ledger.
        self.assertEqual(rotated.reserve(13), struct.pack(">IQ", 13, 1))

    def test_missing_corrupt_identical_or_unassigned_state(self):
        with self.assertRaises(ReservationBlocked):
            NonceLedger(self.client, self.client, EPOCH)
        with self.assertRaises(ReservationBlocked):
            self.ledger().reserve(15)
        self.anchor.unlink()
        with self.assertRaises(ReservationBlocked):
            self.ledger().reserve(13)
        self.anchor.write_bytes(b"fixture-corruption")
        with self.assertRaises(ReservationBlocked):
            self.ledger().reserve(13)


if __name__ == "__main__":
    unittest.main(verbosity=2)
