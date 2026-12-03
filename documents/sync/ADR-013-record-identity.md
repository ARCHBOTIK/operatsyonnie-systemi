# SP-013: Stable record identity and operation receipts

Use a persistent random vault ID and a random, immutable record ID within
that vault. An edit, rename, favorite toggle, or move changes the revision, not
the record ID. The model accepts a versioned opaque envelope, parent revision
and client-generated operation ID. The receipt is scoped to the authenticated
vault and device. An exact retry returns the original revision without
changing the head; reusing the operation ID for different bytes is a conflict.
Save/retry the original encrypted bytes, not a new encryption. A stale parent
does not overwrite the current head; later work defines conflict resolution.

Legacy integer IDs apply only within a category and the source vault. Use a
durable staged origin ID for the same legacy snapshot, not the file path or
record title. Map (vault, origin, category, legacy ID) transactionally and
preserve the encrypted data; complete a real migration only after verifying the
reopened staged copy, with rollback and backup. Older clients are not entitled
to write incremental changes until the compatibility policy permits them.
Separate imports are not automatically merged by matching names or numeric
legacy IDs.

Run from `experiments/record_identity`:
`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v`. Six checks include
20 identical deliveries, stable identity across three edit types, separate
legacy categories, old-revision rejection, failed-batch rollback, and
unknown-schema rejection. This single-connection in-memory model uses opaque
fixtures. The application still needs a persistent migration and outbox,
authenticated validation, concurrent writer/database acceptance, and review of
the payload's identity and revision constraints against SP-004/005/007.
