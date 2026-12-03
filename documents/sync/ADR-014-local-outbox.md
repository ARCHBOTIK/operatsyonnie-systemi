# SP-014: SQLite transactional outbox prototype

Store the new record head, immutable change, and pending item in one
transaction. The SQLite insertion trigger registers the pending item; an
exceeded quota aborts the write without leaving only one of those effects.
The migration queues all existing journal operations conservatively and is
atomic; if old history exceeds the queue cap, it fails rather than silently
dropping history. The caller must handle that case before real migration.

A worker reads at most 500 entries per batch, scoped to the current vault and
device. Retry exact envelope bytes. Remove a queue reference only after a
trusted, authenticated receipt has been matched to the local operation and
revision. The prototype does not implement the receipt transport: the real wire
contract must bind or echo the local revision for this matching rule. A replay
after a successful remote write does not create a second logical change in the
receiver model. Receipt application is transactional; repeat receipts are safe.

Pending limits are 12,000 entries and 16 MiB of envelope bytes. These are
prototype defaults, not OS storage or performance promises. On
acknowledgment the pending reference and its quota are released; immutable
history remains. A retention/export policy and database byte limit are still
needed before enabling real sync. Do not equate empty pending queue with a
smaller file.

## Verification

Run from `experiments/record_identity` with a writable temporary filesystem:
`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v` and
`PYTHONDONTWRITEBYTECODE=1 python3 benchmark_outbox.py`.
Eleven tests passed (six identity plus five outbox). One test exits an actual
child process after commit but before send and reopens the database. It is not
a power-loss test. Another drains 20 delivery attempts to one receiver change.
For 10,000 independent local commits with 256-byte opaque payloads in the
Dot Linux workspace: insert 15.079 s, local batched acknowledgment 0.149 s,
pending content 2,560,000 bytes, SQLite file 5,922,816 bytes both before
and after drain. No network or native devices were part of the benchmark.

No existing app files, user databases, or production endpoints are changed.
