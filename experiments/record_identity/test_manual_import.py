from pathlib import Path
import tempfile
import unittest

from manual_import import LocalCopy, ManualImport
from model import Conflict
from outbox import Outbox

class ImportChecks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.outbox = Outbox(Path(tmp.name) / "copy.db")
        self.addCleanup(self.outbox.close)
        self.active = True
        self.importer = ManualImport(self.outbox,lambda v,d:(v,d)==("v","enrolled"),lambda _:self.active)
        self.rows = [LocalCopy("passwords",1,b"same title version A"),
                     LocalCopy("passwords",2,b"same title version B"),
                     LocalCopy("notes",1,b"note"),LocalCopy("cards",1,b"card")]
        self.importer.store_copies("v","local-transfer",self.rows)

    def envelope(self, vault, record, operation, revision, category, local):
        return b"fixture-sync:"+revision.encode()+b":"+local

    def test_one_time_import_never_enqueues_or_enrolls(self):
        rows = self.importer.copies("v")
        self.assertEqual(len({record for record,_,_ in rows}),4)
        self.assertEqual([body for _,_,body in rows],[r.local_envelope for r in self.rows])
        self.assertEqual(self.outbox.usage(), (0,0))
        with self.assertRaises(Conflict):
            self.importer.adopt("v","unknown",[rows[0][0]],self.envelope,approved=True)
        with self.assertRaises(Conflict):
            self.importer.adopt("v","enrolled",[rows[0][0]],self.envelope)

    def test_approved_adoption_is_selective_and_idempotent(self):
        target = self.importer.copies("v")[1][0]
        self.importer.adopt("v","enrolled",[target],self.envelope,approved=True)
        self.importer.adopt("v","enrolled",[target],self.envelope,approved=True)
        pending = self.outbox.pending("v","enrolled")
        self.assertEqual(len(pending),1)
        self.assertEqual((pending[0][1],pending[0][-1]),(target,b"fixture-sync:"+pending[0][2].encode()+b":same title version B"))

    def test_failed_or_replayed_import_preserves_original_variants(self):
        self.importer.store_copies("v","local-transfer",self.rows)
        with self.assertRaises(Conflict):
            self.importer.store_copies("v","local-transfer",[LocalCopy("notes",9,b"staged"),
                                                            LocalCopy("notes",1,b"different")])
        self.assertEqual(len(self.importer.copies("v")),4)

    def test_lock_during_adoption_rolls_back(self):
        selected = self.importer.copies("v")[0][0]
        def lock(v,r,o,n,c,data):
            self.active = False
            return self.envelope(v,r,o,n,c,data)
        with self.assertRaises(Conflict):
            self.importer.adopt("v","enrolled",[selected],lock,approved=True)
        self.assertEqual(self.outbox.usage(),(0,0))
