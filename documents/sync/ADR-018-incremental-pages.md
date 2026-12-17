# SP-018: Incremental SQLite API fixture

Implements the serializable request and response shape from SP-004 for
atomic push, stable pull windows and applied cursor receipts. Push accepts
up to 100 operations, 4 MiB of JSON and 256 KiB for each decoded envelope.
A batch retry after process restart returns its recorded receipt, and an
identical operation included in a different batch is not appended twice.
A different body under the same idempotency key is refused. No attachments.

Pull is restricted to the enrolled vault/device scope. A continuation pins
the server high-water mark, so new writes do not shift these pages. Stop
at both item and serialized byte limits. Treat page fetch as non-durable
until the client atomically applies changes and advances its cursor; only
then acknowledge. A repeated continuation within its validity window
returns the same page for the same limit. If a window expires or its
in-memory tokens disappear on process restart, reopen from the last
durably acknowledged cursor and deduplicate by operation. Retrying the
initial no-cursor request may open a newer high-water window; it does not
advance the applied cursor. There is a per-scope rate limit with Retry-After.
The fixture has no logging and does not store unencrypted record contents.

Run `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v` in
`experiments/sync_pages` with a writable temporary filesystem. Six tests
passed, including scoped replay after lost responses, 429, sizes and
atomic rejection. Dot SSD run for successive totals of 1, 1,000 and 10,000
fixture operations: about 4, 73 and 457 ms to build requests, commit/read the
new operations and acknowledge. This is not a UI latency or network benchmark.

A trusted auth principal is an input to this fixture, not parsed from
HTTP. Real integration still needs streaming limits and authentication in
the server adapter, persistent cursor/window and distributed rate-limit
policy, expiry/retention, schema and epoch negotiation, verification of
causal/version rules from SP-013/015/016, and source-linked native UI work.

## SP-056 clarification, 2026-12-13

After a local page commit, replay the exact pending ACK before requesting another page. Only 204 confirms delivery. An authenticated 410 with a bounded application/problem+json body, matching status, about:blank and cursor_expired invalidates that cursor only. Discard its pending request and fetch a fresh page without a cursor from the server's durable applied position. A repeated revision remains subject to journal deduplication. No local watermark advances on expiry. Any unverified error retains the pending request. If the response to a committed ACK was lost, replay uses the same durable receipt even across a server restart.
