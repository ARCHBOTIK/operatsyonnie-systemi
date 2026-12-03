# SP-023: Optional Node synchronization HTTP module

`server/sync/handler.mjs` exposes capabilities, bounded push/pull and
cursor acknowledgments. It never starts a listener itself and is disabled
unless explicitly instantiated with a device verifier. It uses a separate
SQLite database, scoped idempotency receipts and stable continuation
windows. It does not mount enrollment or any admin route. Existing relay
and React admin are unchanged. Mount only in the isolated loopback test
until before/after parity and policy review approve integration.

The request validates membership/rights before reading a bounded JSON
body, then verifies them again immediately before writing. It accepts
only allowlisted mutation metadata and canonical base64url opaque
envelopes; the server does not hold a vault key. There is no request body,
identifier, secret, or exception logging. Encoding validation cannot
prove that an authorized producer encrypted its bytes. Real clients
must seal and independently authenticate the SP-007 format. Enrollment,
token issuance/revocation, enforcing the complete causal graph and
PostgreSQL are separate work. The small scoped rate limiter and cursor
store are local, not distributed. Individual acknowledgments assume an
authorized device confirms it applied every event up to the issued
cursor. The prototype does not GC historical writes; at count/byte
caps it returns 503 rather than silently dropping data.

Run `node --test server/sync/test/http.test.mjs` with Node 24. Seven
local loopback tests cover the disabled default, 401/403/409/429,
rechecking access before a pending write commits, scoped replay, no
admin route, rejected plaintext fields, and 10,000 synthetic operations
through HTTP. No device, TLS deployment, token issuance, real server,
or complete OpenAPI acceptance is claimed.
