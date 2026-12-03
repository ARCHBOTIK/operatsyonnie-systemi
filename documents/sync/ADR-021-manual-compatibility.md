# SP-021: One-time transfer remains separate from ongoing sync

| Flow | Existing behavior preserved | Explicit future integration |
| --- | --- | --- |
| LAN merge | Verify the sender archive using the existing flow, import passwords, cards and notes, leave receiver key intact, skip exact duplicates without losing distinct copies. | Read scoped verified staged copies. Never infer enrollment or publish the import merely because it was received. |
| LAN replace | Explicit whole-vault replacement, with existing verification and rollback; not a merge. | Do not implement as mass delete/create on an enrolled vault. Stop background dispatch and preserve encrypted backup/outbox; require separate confirmed reconciliation. |
| Internet single-use | Versioned code with one-time claim, item/bulk import under recipient key without the sender's master password. | One-way manual transfer remains manual. Compatible selected copies can subsequently join an already-enrolled vault by a separate action. |

The local fixture keeps verified imports in a separate registry, with fresh
record IDs and a scoped transfer/slot key; a retry uses the same previously
sealed local bytes. A duplicate display name is not a deletion criterion.
Existing pilot content-based deduplication happens at verification/selection,
not by exposing title or plaintext hashes to an infrastructure service.
There is no enrollment side effect. Adopt only explicitly selected copies
with existing authorization; allocate revision ID before sealing the sync
envelope, and commit its immutable outbox event and adoption marker together.
A stale or locked local session fails the modeled commit. Native integration
must fence session generation in the actual vault gate. The fixture takes
synthetic opaque bytes; it does not modify any existing vault or file format.

Run the fixture tests with `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -q`
in `experiments/record_identity`. Twenty checks pass (four new plus sixteen
regressions). On exact pilot cc17ca0, reran `LAN.NetworkSmoke` and
`InternetTransfer.Smoke`: SPP1 transport, existing archive merge and explicit
replace, code replay, all three record types, owner keys and rollback passed
on synthetic local data. No physical devices, future production sync adapter,
or live archive migration were tested.
