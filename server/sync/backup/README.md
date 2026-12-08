# SP-028: Standalone SQLite restore drill

This local rehearsal backs up **only** the explicitly recognized Node Sync
SQLite schema: opaque changes, request receipts and applied cursors.
It does not copy deployment directories, env files, databases containing
device credentials, relay SQLite state, key material, or user vault backups.
Database metadata remains sensitive even if payloads are correctly sealed.
Do not place exports or trusted digests in public logs or buckets.

Run the server snapshot helper on POSIX with directory `fsync` and owner-only
file permissions. Other platforms are rejected before creating a draft or
publishing an output; Windows native vault snapshots use the separate client
migration implementation. A Windows test run checks this refusal and skips
the four POSIX restore checks. It does not establish server restore acceptance.

Pause writes and isolate test data when performing a restore drill. Take a
versioned backup with `capture(source, absolute_new_path)`. The helper
creates a SQLite backup, checks recognized schema and integrity, writes with
owner-only permissions and publishes without overwriting an existing file.
Store the SHA-256 digest returned by capture in a separately trusted manifest.
SHA-256 detects changes relative to that manifest; it is not proof of
authenticity if the backup and digest are altered together. Protect both
copies with authorized access controls and storage encryption.

Call `restore_verified(archive, trusted_digest, absolute_new_path)` into a
new isolated directory, with no listener and no existing destination.
Validate results against expected fixture counts, then separately reconcile
membership, old cursors and any withheld writes. Never restore credentials
or permit retired devices via a restore. Loss of a client key cannot be
repaired by a server backup. Production PostgreSQL backup and restore, and
backup of operational configuration without secrets, remain separate
acceptance tasks.

Planning targets only: 24h RPO and 2h RTO for a single-node pilot. Verify by
rehearsal at the representative data size. Keep an encrypted, versioned copy
away from the source node under operator-only access. No external storage
was used by this test.

Run `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v` in this directory
with Python 3.11+ and Node 24. Four synthetic checks passed, including
round-trip of actual Node-created rows, rejecting damage, keeping the
original and refusal of credentials or new schema columns. No PostgreSQL
restore, hardware failure, off-host copy or operational RPO/RTO measured.
