# SP-029: Readiness, resource limits, and supervised updates

The optional Node module has two minimal probes. Liveness
`GET /sync/v1/health` reflects process availability only. Readiness
`GET /sync/v1/readiness` additionally checks the opened SQLite store and
free space; output is boolean-success or a generic 503, with no path, counts
or exception details. Base Compose is still supplied only for the legacy
relay and does not host this Sync API. Treat probe failure as reason to stop
sending writes, not to drop data or restart automatically without diagnosis.

Check the free-space reserve before reading a write and recheck just before
the transaction. The sample reserve is 64 MiB; SQLite I/O failure still
needs to be caught if free space changes after the test. The loopback
prototype's hard event/envelope limits and authorization buckets remain
active. When capacity is reached, preserve committed changes and return an
error, not silent eviction. Criteria for automatic retention still depend
on the reviewed snapshot/compaction policy and are not enabled.

On an isolated installation, alert on repeated readiness failure (example:
three consecutive probes), sustained high 429/503 rate, and guard-band
disk headroom. There is no live monitor. Diagnostics accept bounded
status/code fields only; do not aggregate on vault, device, credential,
IP, cursor, or payload. Keep ingestion and publication of diagnostic
counts separate from the public endpoint. A warning cannot authorize
updates or cleanup.

## Update

1. Hold new writes and verify a separately stored backup by restoring it in
   isolation. Compare source version and expected metadata/ciphertext counts.
2. Review migration and image digest; require explicit operator approval.
   `reviewUpgrade` rejects absent/stale backup evidence, unapproved
   changes, missing maintenance mode and destructive rollback after writes.
   It consumes evidence, not proof by itself, and never starts a migration.
3. Apply the audited additive migration to disposable copied data first.
   Check liveness, readiness, authorization and data before considering a
   separately approved deployment. Verify both platform clients separately.
4. If rollout fails before new writes, keep networking closed and consider
   restoring the verified prior version. After accepted writes, preserve logs
   and outbox and reconcile; never overwrite newer data with an older backup.

`node --test server/sync/test/*.test.mjs`: 14 tests passed, including
four operations checks. They use injected low-space readings, an actually
closed fixture database, atomic quota refusal and approval/backup decisions.
No OS disk exhaustion, container update, PostgreSQL, actual retention, or
operational alert stream was exercised.
