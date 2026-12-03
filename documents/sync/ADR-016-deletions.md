# SP-016: Tombstone retention and no ID reuse

Represent deletion by an authenticated revision referencing the known causal
heads. Pull it to enrolled devices as ordered change metadata. An old edit
cannot silently recreate a deleted record ID; keep a refused unsent edit on
the originating device so it can be reviewed or copied to a fresh record.
Preserve concurrent visible heads in the causal store until an explicit
resolution. Never interpret a missing record after compaction as permission
to re-create it with the original ID.

Collect a full tombstone only after the retention interval, only if deletion
is the sole resolved head, and only if every still-enrolled device has
acknowledged at least its sequence as durably **applied**, not merely fetched.
An offline device blocks collection until it catches up or is explicitly
retired. A retired identity cannot rejoin; a replacement starts with a
verified snapshot and a new identity. A reader below the compacted cursor
floor must resnapshot. Keep a minimal permanent internal record-ID fence in
each vault; GC does not make the fence disappear. An eventual alternative to
per-ID fences must prove equivalent under stale clients, rollback and import.

Five reference tests under `experiments/tombstone_policy`:
`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v`. They cover two readers,
old-device writes, retention/cursor boundaries, conflict protection, and
retirement with resnapshot. The model accepts server-authoritative time,
applied cursors and causal heads as input. For integration, persist the
tombstone, fence, cursor floor and conflict state atomically; authenticate
membership and progress, make the snapshot/cursor handoff race-safe, and
show rejected unsent edits without silently discarding them. No real device
or repository data migration has been performed.
