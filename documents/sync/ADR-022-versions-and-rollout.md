# SP-022: Version gates and additive migration

Keep separate namespaces for client release, API protocol, payload schema,
on-disk database format, cursor format and vault key epoch. No field implies
any of the others. Reject a client below the supported release with 426;
unsupported API/payload with 422, stale epoch with 409 and obsolete cursor
format with 410. Keep existing manual-transfer paths separate. Return fixed
error codes and preserve local data and queue on mismatch. The fixture
models a version gate after identity verification by the upstream adapter;
it does not implement that adapter.

Pause server writes before beginning migration. Keep a verified old copy
readable; add new sidecar schema atomically, rerun safely, rehearse rollback
while empty, and enable writes only for supported clients after health
and data checks. Pause again on partial rollout; once new data has been
accepted, rollback is reconciliation/restoration, not DROP TABLE.
Existing clients that understand protocol/payload v1 can continue after
the additive on-disk change; they do not have to read the new DB format.

Run `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v` in
`experiments/version_gate`. Five tests use copied synthetic SQLite data,
including an injected pre-commit migration failure, idempotent retry,
compatible client write, unsupported older client with data unchanged,
and refusal of destructive rollback after a new commit. This does not
exercise an installed old app, a live database or a true rolling deployment.
