# SP-025: PostgreSQL ciphertext storage

**Migration draft and rehearsal SQL, not PostgreSQL acceptance.**
The additive migration owns schema `sp_sync`. It never rewrites older relay
tables. Store UUIDs, epoch and opaque binary envelopes, not titles, credentials,
keys or plaintext. Vault/device foreign keys isolate revisions, parent edges
and cursor acknowledgments; access control must still enforce exact scope
in the API. A PostgreSQL administrator can see allowed routing metadata and
ciphertext in a dump; authentication and encryption are separate. Do not
populate the optional retention table under the v1 protocol, where deletion
flags stay inside the encrypted payload.

For cursor correctness, allocate per-vault sequences by updating the vault row
within the same transaction. This serializes assignment and commit for writers
to the same vault, rather than exposing global sequence allocation order.
A production adapter should perform one vault per transaction, lock exact
membership/current epoch before a write, and enforce acyclic parent ordering.
Only acknowledged-but-verified positions may be persisted. Do not issue newer
cursors on an incomplete commit. Receipt persistence, snapshot/retention
policy and least-privilege database roles remain integration work.

SQLite is suitable for the single-owner standalone prototype, with strict
capacity and frequent encrypted exports, not a supported production
alternative yet. PostgreSQL is the initial target for multi-device
self-hosted service. Do not support both DB engines from the production
container until concurrency and recovery are exercised explicitly.

The PostgreSQL scripts are repeatable in an isolated DB. To collect actual
evidence, point `psql -X -f server/sync/postgresql/smoke.sql` at a fresh,
disposable PostgreSQL database. The harness rehearses clean/empty rollback,
then a preexisting legacy fixture, reruns the migration, measures a
10,000-change pull plan and index sizes, and tests cross-scope constraints.
PostgreSQL and container runtimes were unavailable in this Dot workspace;
the SQL, runtime plan, index sizes and DB adapter are not yet verified.
