from pathlib import Path
import tempfile
import unittest

from model import Change
from outbox import Outbox
from scheduler import Reply, Scheduler

class SchedulerChecks(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path = Path(root.name) / "queue.sqlite"
        self.now = 0

    def open(self, sender):
        queue = Outbox(self.path)
        self.addCleanup(queue.close)
        return queue, Scheduler(queue,"v","d",lambda:self.now,sender,jitter=lambda:0.5)

    def put(self, q):
        r = q.apply("v","d","1",Change("r",None,"create",b"fixture"))
        return r

    def test_25_hours_offline_local_changes_and_restart_then_delivery(self):
        sent = []
        def sender(rows):
            sent.extend(rows)
            return Reply(200,tuple((r[0],r[2]) for r in rows))
        q, s = self.open(sender)
        first = self.put(q)
        self.now += 25 * 3600
        self.assertEqual(s.step(False),"offline")
        second = q.apply("v","d","2",Change("r",first,"edit",b"edit"))
        q2, s2 = self.open(sender)
        self.assertEqual(q2.db.execute("SELECT head FROM records").fetchone(),(second,))
        self.assertEqual(s2.step(True),"delivered")
        self.assertEqual(s2.step(True),"idle")
        self.assertEqual([r[0] for r in sent],["1","2"])

    def test_429_wait_persists_and_resume_cannot_clear_it(self):
        calls = []
        def sender(rows):
            calls.append(rows)
            return Reply(429,retry_after=90)
        q,s = self.open(sender)
        self.put(q)
        self.assertEqual(s.step(True),"backoff")
        self.now = 89
        _,s2 = self.open(sender)
        s2.resume()
        self.assertEqual(s2.step(True),"backoff")
        self.now = 90
        self.assertEqual(s2.step(True),"backoff")
        self.assertEqual(len(calls),2)

    def test_5xx_saturates_attempts_and_keeps_pending(self):
        calls = []
        def sender(rows):
            calls.append(rows)
            raise TimeoutError()
        q,s = self.open(sender)
        self.put(q)
        for trial in range(5):
            self.assertEqual(s.step(True),"retry_exhausted" if trial == 4 else "backoff")
            self.now = s.state()[1]
        self.assertEqual(s.step(True),"retry_exhausted")
        self.assertEqual(len(calls),5)
        self.assertEqual(q.usage(),(1,7))

    def test_lost_reply_and_cancelled_ack_replay_exact_bytes(self):
        seen, committed = [], {}
        def sender(rows):
            seen.append(rows)
            op, _, local_revision, *_ = rows[0]
            committed.setdefault(op,rows[0])
            self.assertEqual(committed[op],rows[0])
            if len(seen) == 1:
                raise TimeoutError()
            return Reply(200,((op,local_revision),))
        q,s = self.open(sender)
        self.put(q)
        self.assertEqual(s.step(True),"backoff")
        self.now = s.state()[1]
        def cancel_after_send():
            return len(seen) == 2
        self.assertEqual(s.step(True,cancel_after_send),"paused")
        self.assertEqual(q.usage(),(1,7))
        s.resume()
        self.assertEqual(s.step(True),"delivered")
        self.assertEqual((len(committed),len(seen)),(1,3))

    def test_no_ack_no_success_and_no_loop_on_unauthorized(self):
        q,s = self.open(lambda _:Reply(200))
        self.put(q)
        self.assertEqual(s.step(True),"protocol_error")
        self.assertEqual(q.usage(),(1,7))
        _, s2 = self.open(lambda _:Reply(401))
        s2.resume()
        self.assertEqual(s2.step(True),"unauthorized")
        self.assertEqual(s2.step(True),"unauthorized")
