"""Single-vault in-memory lifecycle model. Sequence/clock are trusted server inputs."""
from dataclasses import dataclass

class Rejected(ValueError):
    pass

@dataclass(frozen=True)
class Tombstone:
    revision: str
    seq: int
    created: int
    prior_heads: frozenset[str]

class Vault:
    def __init__(self, retention):
        if retention <= 0:
            raise ValueError("retention must be positive")
        self.retention = retention
        self.seq = 0
        self.floor = 0
        self.devices = {}
        self.retired = set()
        self.pending_snapshot = set()
        self.live = set()
        self.tombstones = {}
        self.permanent_fences = set()

    def enroll(self, device):
        if device in self.devices or device in self.retired:
            raise Rejected("device identity already allocated")
        self.devices[device] = 0
        if self.seq > 0:
            self.pending_snapshot.add(device)

    def retire(self, device):
        if device not in self.devices:
            raise Rejected("unknown device")
        del self.devices[device]
        self.pending_snapshot.discard(device)
        self.retired.add(device)

    def complete_snapshot(self, device, seq):
        # Caller must check that the authenticated device actually applied the verified snapshot.
        if device not in self.pending_snapshot or seq != self.seq:
            raise Rejected("a current snapshot is required")
        self.devices[device] = seq
        self.pending_snapshot.remove(device)

    def _active(self, device):
        if device not in self.devices or device in self.pending_snapshot:
            raise Rejected("device not enrolled or needs a current snapshot")

    def acknowledge(self, device, seq):
        self._active(device)
        # Caller verifies the cursor proves contiguous application, not just receipt.
        if not self.devices[device] <= seq <= self.seq:
            raise Rejected("invalid applied cursor")
        self.devices[device] = seq

    def write(self, device, record, *, create=False):
        self._active(device)
        if self.devices[device] < self.floor:
            raise Rejected("stale cursor requires a current snapshot")
        if record in self.permanent_fences or record in self.tombstones:
            raise Rejected("deleted record ID cannot be reused")
        if create == (record in self.live):
            raise Rejected("create requires new ID; edit requires an existing ID")
        self.live.add(record)
        self.seq += 1

    def delete(self, device, record, revision, prior_heads, now):
        """Begin deletion from actual visible heads supplied by the causal store."""
        self._active(device)
        if self.devices[device] < self.floor or record not in self.live or not prior_heads:
            raise Rejected("missing record, stale cursor or missing parent revisions")
        self.live.remove(record)
        self.seq += 1
        self.tombstones[record] = Tombstone(revision, self.seq, now, frozenset(prior_heads))
        return self.tombstones[record]

    def pull_deletions(self, device, after):
        self._active(device)
        if not self.floor <= after <= self.seq:
            raise Rejected("use a current snapshot instead of replaying an obsolete cursor")
        return tuple(sorted(((key, t) for key,t in self.tombstones.items() if t.seq > after),
                            key=lambda pair: pair[1].seq))

    def garbage_collect(self, record, *, now, causal_heads):
        t = self.tombstones.get(record)
        if t is None or now - t.created < self.retention:
            return False
        if causal_heads != {t.revision}:
            return False
        if self.pending_snapshot or any(cursor < t.seq for cursor in self.devices.values()):
            return False
        # These changes MUST be an atomic durable transaction in an implementation.
        self.permanent_fences.add(record)
        self.floor = max(self.floor, t.seq)
        del self.tombstones[record]
        return True
