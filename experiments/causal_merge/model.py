"""Causal conflict policy over verified, opaque revisions; no application I/O."""
from dataclasses import dataclass

class Conflict(ValueError):
    pass

class MissingParents(Conflict):
    def __init__(self, parents):
        self.parents = frozenset(parents)
        super().__init__("revisions are missing causal parents")

@dataclass(frozen=True)
class Revision:
    vault: str
    record: str
    id: str
    parents: frozenset[str]
    envelope: bytes

class Replica:
    def __init__(self):
        self._by_id = {}
        self._heads = {}

    def heads(self, vault, record):
        return self._heads.get((vault, record), frozenset())

    def apply_batch(self, revisions):
        items = tuple(revisions)
        if not 1 <= len(items) <= 500:
            raise ValueError("invalid batch size")
        by_id, heads = self._by_id.copy(), self._heads.copy()
        waiting = []
        for revision in items:
            if (not revision.id or not revision.vault or not revision.record
                    or not isinstance(revision.parents, frozenset)
                    or len(revision.parents) > 32 or revision.id in revision.parents
                    or not isinstance(revision.envelope, bytes) or not revision.envelope):
                raise ValueError("invalid revision")
            waiting.append(revision)
        while waiting:
            next_waiting = []
            for revision in waiting:
                old = by_id.get((revision.vault, revision.id))
                if old is not None:
                    if old != revision:
                        raise Conflict("revision id already assigned to different content")
                    continue
                parents = [by_id.get((revision.vault, pid)) for pid in revision.parents]
                if any(parent is None for parent in parents):
                    next_waiting.append(revision)
                    continue
                if any(parent.record != revision.record for parent in parents):
                    raise Conflict("parents belong to a different record")
                key = (revision.vault, revision.record)
                if not parents and key in heads:
                    raise Conflict("record already has a root")
                by_id[(revision.vault, revision.id)] = revision
                heads[key] = (heads.get(key, frozenset()) - revision.parents) | {revision.id}
            if len(next_waiting) == len(waiting):
                ids = {(r.vault, r.id) for r in next_waiting}
                missing = {(r.vault, pid) for r in next_waiting for pid in r.parents
                           if (r.vault, pid) not in by_id and (r.vault, pid) not in ids}
                if missing:
                    raise MissingParents(missing)
                raise Conflict("cyclic causal history")
            waiting = next_waiting
        self._by_id, self._heads = by_id, heads

    def resolve(self, vault, record, revision, expected_heads, envelope):
        """Caller reencrypts a user-selected or user-merged value before this call."""
        if len(expected_heads) < 2 or self.heads(vault, record) != expected_heads:
            raise Conflict("conflict changed; ask the user to review current versions")
        incoming = Revision(vault, record, revision, expected_heads, envelope)
        self.apply_batch([incoming])
        return incoming
