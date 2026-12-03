# SP-012: Evidence for independent security review

**Status: not independently reviewed; not a security sign-off.** Isolated
experiments from SP-007–009 and the existing pilot relay at
`cc17ca03511aba65536337550d3240732437f633` are different targets. Their tests
do not establish security of an integrated synchronization implementation.

| Area | Rerun evidence in Dot | Independent acceptance still required |
| --- | --- | --- |
| Envelope and KDF | 9 .NET checks: cross-library deterministic vector, wrong key/password, context binding, modified content, parser and allocation checks. | End-to-end platform integration, implementation and serialization review, resource budgets on low-end Android. |
| Nonces | 6 SQLite ledger checks, including independent process termination between two commits and a restored client snapshot. | A real rollback-resistant anchor and recovery procedure; simultaneous rollback of both stores remains outside the demonstrated guarantees. |
| Pairing and replay | 6 policy checks for approval, verifier output binding, expiry and a single concurrent claim. | Select/review the actual key establishment and transport; policy tests assume proof was verified and do not test transport identity. |
| Revocation | 6 local model checks for authz, old epoch/device rejection and atomic rotation. | Real key distribution and immediate cancellation of stale server sessions and streams. |
| Pilot relay/admin | 7 Node tests for limited opaque storage, expiry, authorization, one-time claims and restart. Source uses a restrictive CSP and explicit bearer authentication; neither is a complete browser security assessment. | Review built admin app, CSP through the deployed proxy and all browser/session entry points. No admin XSS/CSRF acceptance or external endpoint testing performed. |

## Rerun

From this checkout, run `python3 -m unittest -v` independently in
`experiments/nonce_ledger`, `experiments/pairing_policy` and
`experiments/device_revocation`. Run
`dotnet run --project experiments/SyncEnvelopePrototype -c Release`.
In the exact pilot checkout, run `npm test` from `server/` under Node 24.
Inputs and credentials are synthetic. None of these commands require access
to a deployed service.

## Required handoff

The independent reviewer needs both Android and Windows release builds, the
exact server/client commit pair, locally isolated representative fixtures, the
sync wire contract, and the threat model. Revisit high-impact findings after
fixes, record reviewer and evidence for each, and keep the release gate open
until approved. Passing the 34 automated checks above does not close SP-012.
