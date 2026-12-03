# SP-020: Verified snapshots and process-stop rollback

The current pilot already has an authenticated SPB1 export and staged
multifile restore. Pin reviewed source to
`cc17ca03511aba65536337550d3240732437f633`. Before a future destructive
migration, keep the current store untouched, write the backup using a new
name, close and reread it, then authenticate and open every category in a
separate staging directory. Never replace the only known-good copy by
default. Retain the verified export and original store until a reopened
target passes the full check. Failed validation or cancellation keeps the
live vault; after an interrupted write, startup resolves the journal
before allowing access. See ADR-011 for password and recovery requirements.

Run with an absolute path to the exact clean pilot checkout:
`dotnet run --project experiments/SnapshotCrashSmoke -c Release -p:PilotRoot=/absolute/path/to/pilot`.

The test uses the real pilot backup, key and file journal classes, linked
against local-file platform stubs. It creates distinct synthetic source and
target vaults and exits a child process immediately after replacing the
first vault file or after all replacements but before persisting commit.
On startup recovery, both cases returned every original encrypted file
byte-for-byte and all three decrypted categories remained readable. A
subsequent successful restore opened all replacement categories without
changing the backup. Ten checks passed. The previous VaultSafety.Smoke
provides wrong-password, damage and cancellation checks.

This is abrupt process termination under Linux, not hard power loss or a
test of native file-provider durability. It uses no app installation or
real data. SP-014's future incremental database is not yet incorporated
into SPB1: it needs a consistent snapshot of outbox/cursors and a restored
client must not reuse obsolete nonce authorization or revive revoked state.
