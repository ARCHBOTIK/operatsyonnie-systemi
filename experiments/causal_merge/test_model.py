import itertools
import unittest

from model import Conflict, MissingParents, Replica, Revision

def rev(id, parents=(), record="r", vault="v"):
    return Revision(vault, record, id, frozenset(parents), ("sealed-" + id).encode())

def replicas():
    left, right = Replica(), Replica()
    left.apply_batch([rev("root"), rev("android", ["root"])])
    right.apply_batch([rev("root"), rev("windows", ["root"])])
    return left, right

class MergeTests(unittest.TestCase):
    def test_delivery_order_does_not_affect_heads(self):
        revisions = [rev("root"), rev("android", ["root"]), rev("windows", ["root"])]
        for ordering in itertools.permutations(revisions):
            replica = Replica()
            replica.apply_batch(ordering)
            self.assertEqual(replica.heads("v", "r"), {"android", "windows"})

    def test_independent_record_does_not_create_conflict(self):
        left, right = replicas()
        left.apply_batch([rev("other", record="different")])
        right.apply_batch([rev("other", record="different"), rev("android", ["root"])])
        self.assertEqual(right.heads("v", "different"), {"other"})
        self.assertEqual(right.heads("v", "r"), {"android", "windows"})

    def test_explicit_resolution_converges_on_both_replicas(self):
        left, right = replicas()
        left.apply_batch([rev("windows", ["root"])])
        merged = left.resolve("v", "r", "resolved", left.heads("v", "r"), b"sealed-choice")
        right.apply_batch([merged, rev("android", ["root"]), merged])
        self.assertEqual(left.heads("v", "r"), right.heads("v", "r"))
        self.assertEqual(right.heads("v", "r"), {"resolved"})

    def test_stale_review_cannot_discard_new_head(self):
        left, _ = replicas()
        left.apply_batch([rev("windows", ["root"])])
        reviewed = left.heads("v", "r")
        left.apply_batch([rev("third", ["root"])])
        with self.assertRaises(Conflict):
            left.resolve("v", "r", "resolved", reviewed, b"sealed-old-choice")
        self.assertEqual(left.heads("v", "r"), {"android", "windows", "third"})

    def test_missing_parent_and_cycle_roll_back_whole_batch(self):
        replica = Replica()
        with self.assertRaises(MissingParents) as failure:
            replica.apply_batch([rev("root"), rev("edit", ["missing"])])
        self.assertEqual(failure.exception.parents, {("v", "missing")})
        self.assertEqual(replica.heads("v", "r"), set())
        with self.assertRaisesRegex(Conflict, "cyclic"):
            replica.apply_batch([rev("a", ["b"]), rev("b", ["a"])])

    def test_cross_record_or_conflicting_id_rejected(self):
        replica = Replica()
        replica.apply_batch([rev("root")])
        with self.assertRaises(Conflict):
            replica.apply_batch([rev("edit", ["root"], record="different")])
        with self.assertRaises(Conflict):
            replica.apply_batch([rev("root", record="different")])
