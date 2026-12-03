from base64 import urlsafe_b64encode
from pathlib import Path
import tempfile
from time import perf_counter
import unittest
from uuid import UUID

from service import MAX_BODY, MAX_ENVELOPE, Problem, Service, wire

WRITER = ("vault","writer")
READER = ("vault","reader")
OTHER = ("other-vault","writer")

def uid(i):
    return str(UUID(int=i))

def mutation(i, envelope=b"fixture"):
    return {"operationId":uid(i),"revisionId":uid(i+20_000),"recordId":uid(i+40_000),
            "parentRevisions":[],"keyEpoch":1,"envelope":urlsafe_b64encode(envelope).rstrip(b"=").decode()}

def batch(*events):
    return wire({"schemaVersion":1,"changes":events})

class PageTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path = Path(root.name) / "service.sqlite"
        self.now = 0

    def service(self,limit=600):
        service = Service(self.path,[WRITER,READER,OTHER],lambda:self.now,limit)
        self.addCleanup(service.close)
        return service

    def test_push_replay_after_restart_and_duplicate_in_another_batch(self):
        s = self.service()
        receipt = s.push(WRITER,uid(10),batch(mutation(1)))
        s2 = self.service()
        self.assertEqual(receipt,s2.push(WRITER,uid(10),batch(mutation(1))))
        s2.push(WRITER,uid(11),batch(mutation(1)))
        self.assertEqual(len(s2.pull(READER)["changes"]),1)
        self.assertEqual(s2.pull(OTHER)["changes"],[])

    def test_atomic_validation_and_no_partial_commit(self):
        s = self.service()
        with self.assertRaises(Problem):
            s.push(WRITER,uid(10),batch(mutation(1),{"invalid":"shape"}))
        self.assertEqual(s.pull(READER)["changes"],[])
        s.push(WRITER,uid(10),batch(mutation(1)))
        with self.assertRaises(Problem) as failure:
            s.push(WRITER,uid(10),batch(mutation(2)))
        self.assertEqual(failure.exception.status,409)

    def test_read_window_replay_new_change_only_in_next_window(self):
        s = self.service()
        s.push(WRITER,uid(10),batch(mutation(1),mutation(2),mutation(3)))
        start = s.pull(READER,limit=1)
        first = s.pull(READER,start["cursor"],limit=1)
        s.push(WRITER,uid(11),batch(mutation(4)))
        self.assertEqual(first,s.pull(READER,start["cursor"],limit=1))
        second = s.pull(READER,first["cursor"],limit=1)
        self.assertFalse(second["hasMore"])
        s.ack(READER,second["cursor"])
        s.ack(READER,start["cursor"])  # cannot move acknowledged sequence backwards
        self.assertEqual(s.pull(READER)["changes"],[mutation(4)])
        with self.assertRaises(Problem):
            s.pull(OTHER,start["cursor"])
        self.now = 901
        with self.assertRaises(Problem) as failure:
            s.pull(READER,start["cursor"])
        self.assertEqual(failure.exception.status,410)

    def test_wire_size_limit_and_page_byte_budget(self):
        s = self.service()
        with self.assertRaises(Problem) as failure:
            s.push(WRITER,uid(10),b"x"*(MAX_BODY+1))
        self.assertEqual(failure.exception.status,413)
        large = b"x"*MAX_ENVELOPE
        with self.assertRaises(Problem) as failure:
            s.push(WRITER,uid(10),batch(mutation(100,large+b"x")))
        self.assertEqual(failure.exception.status,413)
        for group in range(2):
            s.push(WRITER,uid(20+group),batch(*(mutation(i,large) for i in range(10*group,10*(group+1)))))
        first = s.pull(READER,limit=100)
        self.assertTrue(first["hasMore"])
        self.assertLessEqual(len(wire(first)),MAX_BODY)
        second = s.pull(READER,first["cursor"],limit=100)
        self.assertEqual(len(first["changes"])+len(second["changes"]),20)

    def test_rate_limit_has_retry_after(self):
        s = self.service(limit=2)
        s.pull(READER)
        s.pull(READER)
        self.now = 15
        with self.assertRaises(Problem) as failure:
            s.pull(READER)
        self.assertEqual((failure.exception.status,failure.exception.retry_after),(429,45))
        self.now = 60
        self.assertEqual(s.pull(READER)["changes"],[])

    def test_sizes_1_1000_10000(self):
        s = self.service()
        previous = 0
        for size in (1,1000,10000):
            started = perf_counter()
            for begin in range(previous,size,100):
                part = [mutation(i+1) for i in range(begin,min(begin+100,size))]
                s.push(WRITER,uid(begin+100_000),batch(*part))
            page = s.pull(READER,limit=100)
            ids = [row["operationId"] for row in page["changes"]]
            while page["hasMore"]:
                page = s.pull(READER,page["cursor"],limit=100)
                ids.extend(row["operationId"] for row in page["changes"])
            s.ack(READER,page["cursor"])
            self.assertEqual(ids,[uid(i+1) for i in range(previous,size)])
            previous = size
            print(f"total={size} commit+read+ack_ms={(perf_counter()-started)*1000:.1f}")
