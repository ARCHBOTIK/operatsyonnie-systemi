# SP-024: Scoped short-lived device credentials

The local authority accepts registration and minting only through trusted
server-side calls. A pairing adapter must prove device identity, existing
owner approval and scope before invoking those calls. There is deliberately
no public mint, enrollment, or authority admin HTTP endpoint.

Each credential is a random 256-bit bearer, scoped to one registered device,
one vault and a subset of read/write/ack. It expires in at most five minutes,
only its digest is stored, and scope is reloaded on each verification.
Revocation and token deletion are one transaction. Old device IDs cannot be
silently re-enrolled. The Node module checks exact scope and operation, and
rechecks after consuming a write body. The next request in the same process
is denied immediately after revocation. Already emitted responses cannot be
recalled; replayed writes stay deduplicated and the same bearer value is not
proof of possession. Support for real pairing, key rotation/revocation
across a cluster, TLS, and token issuance UI are not implemented here.

The HTTP layer has both authorized scope and pre-auth direct socket rate
budgets. It ignores untrusted forwarding headers. Optional telemetry
receives only a fixed status and code; it never receives an IP, credential
or body. In a trusted proxy topology the local direct peer budget would
need a deployment-specific ingress policy.

Run `node --test server/sync/test/*.test.mjs`: 10 tests passed on loopback,
three new access tests plus seven HTTP regressions. All credentials were
generated for synthetic fixtures, no real devices or public service used.
