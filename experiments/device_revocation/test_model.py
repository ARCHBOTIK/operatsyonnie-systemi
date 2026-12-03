import sqlite3
import unittest

from model import Denied, active_device, initialize, pull_envelope, revoke


class RevocationTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        initialize(self.db)
        self.db.executemany("INSERT INTO vault VALUES (?,1)", [("v",), ("other",)])
        self.db.executemany("INSERT INTO device VALUES (?,?,?,?,1,0)", [
            ("owner", "v", b"fixture", "owner"),
            ("gone", "v", b"fixture", "member"),
            ("remain", "v", b"fixture", "member"),
            ("outside", "other", b"fixture", "owner"),
        ])
        self.db.execute("INSERT INTO delivery VALUES ('v','gone',1,?)", (b"old opaque",))
        self.db.commit()
        self.valid = {"owner": b"opaque 1", "remain": b"opaque 2"}

    def revoke(self, **kw):
        args = dict(vault="v", owner="owner", target="gone", request_epoch=1,
                    envelopes=self.valid, now=1)
        return revoke(self.db, **(args | kw))

    def test_rotate_and_audit(self):
        self.assertEqual(self.revoke(), 2)
        self.assertEqual(pull_envelope(self.db, "v", "remain", 2), b"opaque 2")
        self.assertEqual(self.db.execute("SELECT actor,revoked,epoch FROM rotation").fetchone(),
                         ("owner", "gone", 2))

    def test_stale_credentials_and_revoked_device(self):
        self.revoke()
        for device, epoch in (("gone", 1), ("gone", 2), ("remain", 1), ("outside", 2)):
            with self.subTest(device=device, epoch=epoch), self.assertRaises(Denied):
                pull_envelope(self.db, "v", device, epoch)

    def test_bad_recipient_set_keeps_old_state(self):
        for envelopes in ({}, self.valid | {"gone": b"invalid"}, {"owner": b"only"},
                          self.valid | {"remain": b""}):
            with self.assertRaises(Denied):
                self.revoke(envelopes=envelopes)
            self.assertEqual(pull_envelope(self.db, "v", "gone", 1), b"old opaque")
            self.assertEqual(self.db.execute("SELECT COUNT(*) FROM rotation").fetchone(), (0,))

    def test_wrong_role_vault_and_self_revoke_denied(self):
        for v in (dict(owner="remain"), dict(owner="outside"), dict(target="outside"),
                  dict(target="owner")):
            with self.assertRaises(Denied):
                self.revoke(**v)

    def test_mid_transaction_abort_preserves_old_epoch(self):
        self.db.executescript("""
        CREATE TRIGGER reject_rotation BEFORE INSERT ON rotation BEGIN
            SELECT RAISE(ABORT, 'fixture');
        END;
        """)
        with self.assertRaises(sqlite3.IntegrityError):
            self.revoke()
        self.assertEqual(pull_envelope(self.db, "v", "gone", 1), b"old opaque")
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM delivery WHERE epoch=2").fetchone(), (0,))

    def test_no_reactivation_under_old_device_id(self):
        self.revoke()
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT INTO device VALUES ('gone','v',?,'member',1,0)", (b"fixture",))
        with self.assertRaises(Denied):
            active_device(self.db, "v", "gone", 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
