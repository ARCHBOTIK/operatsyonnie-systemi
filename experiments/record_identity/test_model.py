import unittest
from model import Change, Conflict, Model

class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.model = Model()
        self.addCleanup(self.model.close)

    def test_edit_favorite_move_keep_same_record(self):
        revision = self.model.apply("vault", "device", "new", Change("uuid", None, "create", b"sealed-old"))
        for op, kind in enumerate(("edit", "favorite", "move")):
            revision = self.model.apply("vault", "device", str(op),
                                        Change("uuid", revision, kind, f"sealed-{kind}".encode()))
        self.assertEqual(self.model.db.execute("SELECT record,head FROM records").fetchall(),
                         [("uuid", revision)])
        self.assertEqual(self.model.db.execute("SELECT COUNT(*) FROM changes").fetchone(), (4,))

    def test_retry_20_times_returns_same_revision(self):
        change = Change("uuid", None, "create", b"sealed")
        revisions = [self.model.apply("vault", "device", "same", change) for _ in range(20)]
        self.assertEqual(len(set(revisions)), 1)
        self.assertEqual(self.model.db.execute("SELECT COUNT(*) FROM changes").fetchone(), (1,))
        with self.assertRaises(Conflict):
            self.model.apply("vault", "device", "same", Change("uuid", None, "create", b"different"))

    def test_stale_revision_does_not_replace_head(self):
        original = self.model.apply("vault", "device", "new", Change("uuid", None, "create", b"a"))
        head = self.model.apply("vault", "device", "edit", Change("uuid", original, "edit", b"b"))
        with self.assertRaises(Conflict):
            self.model.apply("vault", "another", "edit", Change("uuid", original, "edit", b"c"))
        self.assertEqual(self.model.db.execute("SELECT head FROM records").fetchone(), (head,))

    def test_each_legacy_category_retained_and_repeatable(self):
        rows = [("passwords", 1, b"a"), ("cards", 1, b"b"), ("notes", 1, b"c")]
        ids = self.model.migrate("vault", "device", "snapshot", rows)
        self.assertEqual(len(set(ids)), 3)
        self.assertEqual(ids, self.model.migrate("vault", "device", "snapshot", rows))
        stored = dict(self.model.db.execute("SELECT record,envelope FROM changes"))
        self.assertEqual([stored[record] for record in ids], [row[2] for row in rows])
        other = self.model.migrate("other-vault", "device", "snapshot", rows)
        self.assertFalse(set(ids) & set(other))

    def test_failed_migration_rolls_back_all_rows(self):
        with self.assertRaises(Conflict):
            self.model.migrate("vault", "device", "snapshot", [("notes", 1, b"a"), ("notes", 1, b"b")])
        for table in ("records", "legacy_ids", "changes"):
            self.assertEqual(self.model.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone(), (0,))

    def test_unknown_version_cannot_create_record(self):
        with self.assertRaises(ValueError):
            self.model.apply("vault", "device", "new", Change("uuid", None, "create", b"a", 99))
        self.assertEqual(self.model.db.execute("SELECT COUNT(*) FROM records").fetchone(), (0,))
