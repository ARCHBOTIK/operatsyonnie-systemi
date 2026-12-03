# SP-017: Offline-first dispatch prototype

Local writes commit to SP-014 independently of connectivity, within its
queue limit. Opening a new scheduler against the same SQLite file retains
pending operations, pause and retry state. Pump one bounded batch per
step; a foreground/network driver may wake it when eligible. Do not retry
in a tight loop on offline detection. Send the original envelope bytes.

Retry socket failures, 408, 429 and 5xx up to five consecutive failures
with exponential delay and bounded jitter. Honor supported Retry-After
through restart or manual resume; for an unsupported value stop instead
of scheduling earlier. Other non-success statuses hold with a reason.
Application code must verify identity and authenticity of receipts before
passing them in. A successful response without exact receipts for the
batch is not delivery. Acknowledgment removes only exact pending entries.
Cancel/pause preserves the queue; an already accepted remote request may
return after cancel and be safely replayed under the same operation ID.

Run `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v` in
`experiments/record_identity`. There are five scheduler tests and eleven
identity/outbox regressions. Offline 25 hours is simulated by advancing
the test clock, then reopening the SQLite file. The receiver is a stub
that deduplicates receipts, not an actual Android/Windows sync server.
Production needs an authenticated transport adapter with deadlines,
nonblocking native cancellation, one owner per scope across surfaces,
and a policy for significant device clock changes. No app, real data,
deployment, or network settings are changed.
