# SP-011: Restore from an encrypted offline backup

**Status:** verified in a source-linked .NET harness on a fresh directory, not
on a native device. Reviewed pilot `cc17ca03511aba65536337550d3240732437f633`.
No format change, optional recovery-key implementation or migration in this branch.

## Recovery runbook

1. While the vault still opens, use the app's encrypted backup action. Wait for
   the verification result. Keep an older verified copy until the new one has
   been restored on a spare device or isolated profile. Store an encrypted copy
   independently of the only device that can currently open the vault.
2. On the spare/new device, make the backup file locally available. Disconnect
   networking. Use the restore action and supply the **master password valid at
   the time of export**. Changing the password later does not rewrite a backup.
3. On restore into an existing installation, retain a verified backup of the
   current vault first. Confirm replacement only if intended; this is a full
   restore, not a merge. Open the restored vault and verify representative
   entries in passwords, cards and notes before removing an older copy.
4. If the file is damaged, the password is rejected, or the transaction cannot
   be verified, do not delete the current vault. Try a previously verified copy.
   If a device is lost but another trusted device can open the vault, recover
   from the trusted device and revoke the lost device when that feature is live.
   If there is no usable vault copy or the backup credential is unavailable,
   the server cannot reconstruct the vault.

Suggested copy beside backup/export and restore:
> Сохраните копию отдельно от устройства. Для восстановления нужен
> мастер-пароль, действовавший при создании копии. Если потеряны и доступ
> к хранилищу, и возможность открыть резервную копию, восстановить записи
> не получится.

## What is checked before replacement

The pilot's `VaultBackup` uses an authenticated SPB1 container with three
encrypted categories and the wrapped key. The save path reopens the just-written
file and checks it is byte-exact. The restore path stages the files, validates the
key container, authenticates the backup and each category, then checks
cancellation and confirmation. A journal protects multi-file replacement;
failed rollback blocks unlock until local recovery rather than opening a
partially restored vault. A byte-exact read-back is not a substitute for testing
restore with the backup's password.

A later opt-in recovery key is a separate project decision: it would grant
vault access independently of the password, needs independent design review,
strong entropy and offline storage, and must never be silently generated or
uploaded. Changing/revoking future recovery credentials would not invalidate
copies already held by someone else. The pilot has no recovery-key bypass.

## Evidence and acceptance still required

On the exact pilot, run `dotnet run --project VaultSafety.Smoke -c Release`.
The harness passed 21 assertions in this run, including fresh-directory restore
of all three populated categories, invalid password and damaged archive without
live data replacement, cancellation, and rollback after partial installation.
The restore path under test uses local files only, not a server. Android
document provider, Windows file picker, native process kill during replacement
and independent operator repeat have not been verified. This is not acceptance
of real user data migration.
