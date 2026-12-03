"""Single-owner offline push scheduler over the persistent outbox prototype."""
from dataclasses import dataclass
from random import random
from threading import Lock


@dataclass(frozen=True)
class Reply:
    status: int
    receipts: tuple[tuple[str, str], ...] = ()
    retry_after: int | None = None  # transport normalizes Retry-After to seconds


class Scheduler:
    MAX_TRIES = 5
    MAX_BACKOFF = 120

    def __init__(self, queue, vault, device, clock, transport, jitter=random):
        self.queue = queue
        self.scope = (vault, device)
        self.clock, self.transport, self.jitter = clock, transport, jitter
        self._running = Lock()
        with queue.db:
            queue.db.execute("""
                CREATE TABLE IF NOT EXISTS scheduler_state(
                  vault TEXT NOT NULL, device TEXT NOT NULL, attempts INTEGER NOT NULL,
                  deadline REAL NOT NULL, hold TEXT NOT NULL, PRIMARY KEY(vault,device)
                )
            """)
            queue.db.execute("INSERT OR IGNORE INTO scheduler_state VALUES (?,?,0,0,'')", self.scope)

    def state(self):
        return self.queue.db.execute(
            "SELECT attempts,deadline,hold FROM scheduler_state WHERE vault=? AND device=?", self.scope
        ).fetchone()

    def _save(self, attempts, deadline, hold):
        with self.queue.db:
            self.queue.db.execute(
                "UPDATE scheduler_state SET attempts=?,deadline=?,hold=? WHERE vault=? AND device=?",
                (attempts,deadline,hold,*self.scope)
            )

    def pause(self):
        attempts, deadline, hold = self.state()
        self._save(attempts, deadline, "paused")

    def resume(self):
        # A manual resume may restart a spent retry budget, but never shortens Retry-After.
        _, deadline, _ = self.state()
        self._save(0, deadline, "")

    def cancel(self):
        self.pause()

    def step(self, online, cancelled=lambda: False):
        if not self._running.acquire(blocking=False):
            return "busy"
        try:
            if cancelled():
                self.cancel()
                return "paused"
            attempts, deadline, hold = self.state()
            if hold:
                return hold
            if not online:
                return "offline"
            if self.clock() < deadline:
                return "backoff"
            batch = tuple(self.queue.pending(*self.scope, limit=100))
            if not batch:
                return "idle"
            try:
                reply = self.transport(batch)
            except (ConnectionError, TimeoutError):
                reply = Reply(503)
            if cancelled() or self.state()[2] == "paused":
                self.cancel()
                return "paused"
            if 200 <= reply.status < 300:
                expected = {(row[0], row[2]) for row in batch}
                if len(reply.receipts) != len(expected) or set(reply.receipts) != expected:
                    self._save(attempts, deadline, "protocol_error")
                    return "protocol_error"
                self.queue.acknowledge(*self.scope, reply.receipts)
                self._save(0, 0, "")
                return "delivered"
            if reply.status in (408, 429) or 500 <= reply.status <= 599:
                attempts += 1
                cap = min(self.MAX_BACKOFF, 2 ** attempts)
                wait = cap * (0.5 + 0.5 * min(1.0, max(0.0, self.jitter())))
                if reply.retry_after is not None:
                    if type(reply.retry_after) is not int or not 0 <= reply.retry_after <= 86_400:
                        # Reject malformed or unsupported delays instead of polling early.
                        self._save(attempts, deadline, "protocol_error")
                        return "protocol_error"
                    wait = max(wait, reply.retry_after)
                hold = "retry_exhausted" if attempts >= self.MAX_TRIES else ""
                self._save(attempts, self.clock() + wait, hold)
                return hold or "backoff"
            hold = {401:"unauthorized", 403:"blocked", 409:"conflict"}.get(reply.status, "protocol_error")
            self._save(attempts,deadline,hold)
            return hold
        finally:
            self._running.release()
