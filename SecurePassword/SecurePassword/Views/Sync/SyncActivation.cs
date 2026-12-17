using SecurePassword.SyncStorage;

namespace SecurePassword.Views.Sync;

internal sealed class JournalRecoveryException : InvalidOperationException;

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
            var parts = raw.Split(':', 3);
            if (parts.Length != 3 || parts[0] is not ("preparing" or "upgrading" or "active") ||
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
            if (parts[0] == "active") return journal;
            if (parts[0] == "preparing" && (journal.AllHeads().Count != 0 || journal.AppliedPages != 0 ||
                journal.ReadPendingAcknowledgement() is not null || journal.PendingCount != 0))
                throw new JournalRecoveryException();
            await Verify(raw);
            var active = $"active:{id:D}:{binding}";
            await write(active);
            await Verify(active);
            return Open(false);
        }
        catch (InvalidDataException) { throw new JournalRecoveryException(); }
        finally { Gate.Release(); }
    }
}
