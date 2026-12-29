using SecurePassword.SyncStorage;

namespace SecurePassword.Views.Sync;

internal sealed partial class VaultSyncRuntime
{
    private const string MigrationState = "securepassword.local-migration.v1";
    private readonly SemaphoreSlim transition = new(1, 1);

    private VaultMigration LocalMigration(Action guard) => new(vault, keys, Path.GetDirectoryName(journalPath)!,
        () => SecureStorage.Default.GetAsync(MigrationState).GetAwaiter().GetResult(),
        value => SyncProtectedStorage.WriteAsync(MigrationState, value).GetAwaiter().GetResult(), guard);

    internal async Task<(string Binding, string Prompt, bool Undo, bool First)> PreviewAsync(CancellationToken ct)
    {
        var (p, state) = await Protected();
        var binding = Binding(state);
        var saved = await SecureStorage.Default.GetAsync(Consent);
        var stage = await SecureStorage.Default.GetAsync(MigrationState);
        if (Configured || saved is not null && !saved.StartsWith("preparing:", StringComparison.Ordinal))
            throw new JournalRecoveryException();
        var stats = await Task.Run(() => LocalMigration(ct.ThrowIfCancellationRequested).Inspect(), ct);
        if (stage is not (null or "idle") && !stage.StartsWith($"ready:{binding}:", StringComparison.Ordinal)
            && !stage.StartsWith($"installed:{binding}:", StringComparison.Ordinal)
            && !stage.StartsWith($"sealed:{binding}:", StringComparison.Ordinal))
            throw new EpochChangedException();
        var prefix = stage is null or "idle"
            ? "Будет создана и проверена локальная зашифрованная копия."
            : "Подключение прервано. Копия сохранена. Можно продолжить проверку.";
        if ((stage is null or "idle") && saved is not null) throw new JournalRecoveryException();
        var mode = p.Role == "viewer" ? "Изменения останутся локально. Получать данные только для чтения?"
            : "Передавать записи и удаления в подтверждённое хранилище?";
        return (binding + ":" + stats.Fingerprint,
            $"Только синтетические данные. {prefix}\nБез истории — {stats.Legacy}, локальных изменений — {stats.Dirty}, удалений — {stats.Deleted}.\n{mode}",
            stage is not (null or "idle") && saved is null && !stage.StartsWith("sealed:", StringComparison.Ordinal),
            stage is null or "idle");
    }

    internal async Task MigrateAsync(long generation, CancellationToken ct, string? expected,
        bool rollback, IProgress<string>? progress, Func<Task<bool>>? confirm = null)
    {
        await transition.WaitAsync(ct);
        try
        {
            var version = keys.KeyVersion;
            void Current()
            {
                ct.ThrowIfCancellationRequested();
                if (!session.IsAuthenticated || session.Generation != generation || !keys.IsDekLoaded() ||
                    keys.KeyVersion != version || Volatile.Read(ref management) != 0) throw new OperationCanceledException();
            }
            Current();
            var (p, state) = await Protected();
            var binding = Binding(state);
            var saved = await SecureStorage.Default.GetAsync(Consent);
            var stage = await SecureStorage.Default.GetAsync(MigrationState);
            Current();
            if (Configured || saved is not null && (rollback || !saved.StartsWith("preparing:", StringComparison.Ordinal)))
                throw new JournalRecoveryException();
            if (expected is not null && !expected.StartsWith(binding + ":", StringComparison.Ordinal))
                throw new EpochChangedException();
            if (await CurrentBinding() != binding || await SecureStorage.Default.GetAsync(Consent) != saved)
                throw new JournalRecoveryException();
            var migration = LocalMigration(Current);
            if (rollback)
            {
                progress?.Report("Восстановление исходных файлов…");
                await Task.Run(() => migration.Replace(binding, true), ct);
                progress?.Report("Локальная копия восстановлена. Передача отключена.");
                return;
            }
            if (stage is null or "idle")
            {
                if (saved is not null) throw new JournalRecoveryException();
                progress?.Report("Создание и проверка зашифрованной копии…");
                await Task.Run(() => migration.Prepare(binding,
                    expected?[(binding.Length + 1)..] ?? migration.Inspect().Fingerprint), ct);
            }
            if (confirm is not null)
            {
                Current();
                if (!await confirm())
                {
                    progress?.Report("Файлы не заменены. Копия сохранена. Можно продолжить или восстановить исходное состояние.");
                    return;
                }
                Current();
                if (await CurrentBinding() != binding || await SecureStorage.Default.GetAsync(Consent) != saved)
                    throw new JournalRecoveryException();
            }
            bool sealedLocal = stage?.StartsWith("sealed:", StringComparison.Ordinal) == true;
            if (!sealedLocal && stage?.StartsWith("installed:", StringComparison.Ordinal) != true)
            {
                progress?.Report("Подключение записей…");
                await Task.Run(() => migration.Replace(binding, false), ct);
            }
            progress?.Report("Повторное открытие и проверка записей…");
            await Task.Run(() =>
            {
                if (sealedLocal) migration.CheckInstalled(binding);
                else migration.SealInstallation(binding);
            }, ct);
            Current();
            if (await CurrentBinding() != binding || await SecureStorage.Default.GetAsync(Consent) != saved)
                throw new JournalRecoveryException();
            // Rollback closed before activation, even if a later restore loses consent.
            var journal = await activation.OpenAsync(new(new(p.Origin), p.Vault, state.Device),
                binding, true, CurrentBinding, Current, ct);
            await Task.Run(journal.RequireFresh, ct);
            Current();
        }
        finally { transition.Release(); }
        progress?.Report("Копия проверена. Сверка с сервером…");
        await Scheduler.RetryAsync(ct);
    }

    // Isolated installed checks use the same path after explicit test setup.
    internal Task EnableAsync(long generation, CancellationToken ct) =>
        MigrateAsync(generation, ct, null, false, null);

    internal async Task<string> InventoryAsync(CancellationToken ct)
    {
        if (!Configured) throw new JournalRecoveryException();
        var (p, state) = await Protected();
        var journal = await activation.OpenAsync(new(new(p.Origin), p.Vault, state.Device),
            Binding(state), false, CurrentBinding, ct.ThrowIfCancellationRequested, ct);
        return await Task.Run(() =>
        {
            var local = vault.Exclusive(vault.Inventory);
            var saved = journal.Inventory();
            if (local.Any(x => x.Sync is null))
                throw new JournalRecoveryException();
            ct.ThrowIfCancellationRequested();
            return $"Локальные изменения — {local.Count(x => x.Sync?.Dirty == true)}, без истории — {local.Count(x => x.Sync is null)}, " +
                $"удаления — {local.Count(x => x.Sync?.Deleted == true)}.\nВ очереди — {saved.Waiting}, подтверждено — {saved.Accepted}, " +
                $"конфликты — {saved.Conflicts}.\n" +
                (saved.Prepared ? "Пакет подготовлен. Результат отправки неизвестен. " : "") +
                (saved.Pending ? "Ожидается проверка файлов и подтверждение страницы. " : "") +
                "Для продолжения нажмите «Повторить».";
        }, ct);
    }
}
