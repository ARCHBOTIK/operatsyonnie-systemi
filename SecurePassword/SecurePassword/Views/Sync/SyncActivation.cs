using SecurePassword.SyncStorage;

namespace SecurePassword.Views.Sync;

// Only the protected preparing state permits creation. An upgrade from the
// original consent format always requires an existing, correctly scoped journal.
internal sealed class SyncActivation(string path, Func<Task<string?>> read, Func<string, Task> write)
{
    private static readonly SemaphoreSlim Gate = new(1, 1);

    internal async Task<SyncJournal> OpenAsync(SyncScope scope, string binding, bool enable,
        Func<Task<string>> currentBinding, Action guard, CancellationToken ct)
    {
        async Task Verify(string? expected)
        {
            guard();
            if (await read() != expected) throw new JournalRecoveryException();
            if (await currentBinding() != binding) throw new EpochChangedException();
            guard();
        }

        await Gate.WaitAsync(ct);
        try
        {
            var raw = await read();
            await Verify(raw);
            if (raw is not null && !raw.Contains(':') && raw != binding) throw new EpochChangedException();
            if (raw is null || raw == binding)
            {
                if (raw is null && (!enable || File.Exists(path)) || raw is not null && !File.Exists(path))
                    throw new JournalRecoveryException();
                var stage = raw is null ? "preparing" : "upgrading";
                raw = $"{stage}:{Guid.NewGuid():D}:{binding}";
                await write(raw);
                await Verify(raw);
            }
            var parts = raw.Split(':');
            if (parts.Length < 3 || parts[0] is not ("preparing" or "upgrading" or "active" or "intent") ||
                parts[0] is "preparing" or "upgrading" && parts.Length != 3 ||
                !Guid.TryParseExact(parts[1], "D", out var id) || id == Guid.Empty)
                throw new JournalRecoveryException();
            if (parts[2] != binding) throw new EpochChangedException();

            if (!File.Exists(path))
            {
                if (!enable || parts[0] != "preparing") throw new JournalRecoveryException();
                // Never expose a half-created database to the scheduler.
                var staging = $"{path}.{id:D}.new";
                _ = new SyncJournal(staging, scope.Origin, scope.Vault, scope.Device, id, create: true, guard: guard);
                await Verify(raw);
                File.Move(staging, path);
            }

            SyncJournal Open(bool upgrade) =>
                new(path, scope.Origin, scope.Vault, scope.Device, id, upgrade: upgrade, guard: guard);
            var journal = Open(parts[0] == "upgrading");
            var identity = $"{id:D}:{binding}";
            // A legacy consent proves scope at most. Keep the journal readable
            // for inspection, with no checkpoint attached and no dispatch.
            if (parts[0] == "upgrading" || raw == $"active:{identity}")
            {
                await Verify(raw);
                var held = $"active:{identity}:unverified";
                await write(held);
                await Verify(held);
                return journal;
            }
            if (raw == $"active:{identity}:unverified") return journal;

            var protection = new JournalCheckpoint(identity, read, write);
            var point = journal.CurrentPoint();
            var active = protection.Active(point);
            if (parts[0] != "preparing" && raw != active && raw != protection.Intent(point))
                throw new JournalRecoveryException();
            if (parts[0] == "preparing" && (journal.AllHeads().Count != 0 || journal.AppliedPages != 0 ||
                journal.ReadPendingAcknowledgement() is not null || journal.PendingCount != 0))
                throw new JournalRecoveryException();
            await Verify(raw);
            if (raw != active) await write(active);
            await Verify(active);
            journal.Attach(protection);
            return journal;
        }
        catch (Exception ex) when (ex is InvalidDataException or Microsoft.Data.Sqlite.SqliteException)
        { throw new JournalRecoveryException(); }
        finally { Gate.Release(); }
    }
}
