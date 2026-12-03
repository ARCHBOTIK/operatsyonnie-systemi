import unittest

from model import Rejected, Vault

class DeleteTests(unittest.TestCase):
    def setUp(self):
        self.v = Vault(retention=30)
        for device in ["phone", "windows"]:
            self.v.enroll(device)
        self.v.write("phone", "r", create=True)
        self.t = self.v.delete("phone", "r", "delete-rev", {"prior"}, now=10)

    def test_both_devices_observe_same_causal_tombstone(self):
        for device in ["phone", "windows"]:
            self.assertEqual(self.v.pull_deletions(device,0), (("r",self.t),))
        self.assertEqual(self.t.prior_heads, {"prior"})

    def test_offline_client_cannot_restore_deleted_id(self):
        for create in [True,False]:
            with self.assertRaisesRegex(Rejected,"cannot be reused"):
                self.v.write("windows","r",create=create)
        self.assertFalse(self.v.garbage_collect("r",now=50,causal_heads={"delete-rev"}))

    def test_gc_requires_time_and_all_applied_cursors(self):
        self.v.acknowledge("phone",self.t.seq)
        self.v.acknowledge("windows",self.t.seq)
        self.assertFalse(self.v.garbage_collect("r",now=39,causal_heads={"delete-rev"}))
        self.assertTrue(self.v.garbage_collect("r",now=40,causal_heads={"delete-rev"}))
        with self.assertRaisesRegex(Rejected,"obsolete cursor"):
            self.v.pull_deletions("windows",0)
        with self.assertRaisesRegex(Rejected,"cannot be reused"):
            self.v.write("windows","r",create=True)
        self.v.write("windows","fresh-id",create=True)

    def test_conflict_prevents_collection_even_if_everyone_acknowledged(self):
        for device in ["phone","windows"]:
            self.v.acknowledge(device,self.t.seq)
        self.assertFalse(self.v.garbage_collect("r",now=200,causal_heads={"delete-rev","concurrent-edit"}))
        self.assertIn("r",self.v.tombstones)

    def test_retirement_unblocks_gc_without_reusing_old_identity(self):
        self.v.acknowledge("phone",self.t.seq)
        self.v.retire("windows")
        self.assertTrue(self.v.garbage_collect("r",now=50,causal_heads={"delete-rev"}))
        with self.assertRaises(Rejected):
            self.v.enroll("windows")
        self.v.enroll("new")
        with self.assertRaisesRegex(Rejected,"current snapshot"):
            self.v.write("new","fresh",create=True)
        with self.assertRaises(Rejected):
            self.v.complete_snapshot("new",0)
        self.v.complete_snapshot("new",self.t.seq)
        with self.assertRaisesRegex(Rejected,"cannot be reused"):
            self.v.write("new","r",create=True)
        self.v.write("new","fresh",create=True)
