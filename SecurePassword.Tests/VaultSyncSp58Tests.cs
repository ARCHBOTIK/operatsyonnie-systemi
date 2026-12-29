using System.Diagnostics;
using SecurePassword.ViewModels.Vault;
using SecurePassword.Views.Sync;
using SecurePassword.SyncStorage;
using Xunit;

namespace SecurePassword.Tests;

public sealed partial class VaultSyncTests
{
    [Fact]
    public async Task Sp58Chain()
    {
        var sizes = Environment.GetEnvironmentVariable("SP058_BENCH") == "1"
            ? new[] { 100, 1000, 10000 } : [100, 101];
        foreach (int count in sizes)
        {
            consent = null;
            if (server.Count > 1) server.RemoveRange(1, server.Count - 1);
            b.Cursor = 0;

            if (count == 100) a.Note("start");
            if (count == 100) await a.Sync();
            while (server.Count < count)
                server.Add(Incoming(server[^1].RecordId, [server[^1].RevisionId], $"item-{server.Count}"));
            await Reopen(true);
            var timer = Stopwatch.StartNew();
            await Receive(() => { });
            var elapsed = timer.ElapsedMilliseconds;
            timer.Restart();
            await Reopen();
            Assert.Equal(count, b.Cursor);
            Assert.Null(b.Journal.ReadPendingAcknowledgement());
            Assert.Equal($"item-{count-1}", Assert.Single(b.Notes.getAll()).Content);
            Console.WriteLine($"SP058 {count} {elapsed}ms reopen {timer.ElapsedMilliseconds}ms peak {Process.GetCurrentProcess().PeakWorkingSet64}");
            File.Move(Database, Database + count);
            foreach (var path in Directory.GetFiles(Path.Combine(root.FullName, "2"), "notes.dat"))
                File.Move(path, path + count);
        }
    }

    private string? manifest;
    private VaultMigration Migration(Action? guard = null) =>
        a.Migration(() => manifest, next => manifest = next, guard);

    private void Legacy()
    {
        a.Passwords.TrackChanges = a.Cards.TrackChanges = a.Notes.TrackChanges = false;
        a.Passwords.AddAndSave(new() { Id = 42, Title = "synthetic", Login = "user", Password = "test" });
        a.Cards.AddAndSave(new() { Id = 42, Title = "test", CardNumber = "000000000000", BankName = "demo" });
        a.Note("synthetic note");
        a.Restart();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Sp58ConnectAndReopen(bool empty)
    {
        if (!empty) Legacy();
        var migration = Migration();
        var preview = migration.Inspect();
        int expected = empty ? 0 : 3;
        Assert.Equal(expected, preview.Legacy);
        migration.Prepare("synthetic", preview.Fingerprint);
        Assert.Empty(server);
        Assert.Empty(a.Vault.Entries());
        a.Restart();
        Migration().Replace("synthetic", false);
        a.Restart();
        Migration().CheckInstalled("synthetic");
        Assert.Throws<JournalRecoveryException>(() => Migration().Replace("synthetic", false));
        Assert.Equal(expected, a.Vault.Dirty);
        if (!empty) Assert.Equal(42, Assert.Single(a.Passwords.getAll()).Id);
        a.LosePush = !empty;
        if (!empty)
        {
            await Assert.ThrowsAsync<TimeoutException>(() => a.Sync());
            var held = a.Journal.Inventory();
            Assert.True(held.Prepared);
            Assert.Equal(0, held.Accepted);
            Assert.Equal(3, held.Waiting);
            a.Restart();
        }
        await a.Sync();
        await b.Sync();
        a.Restart();
        await a.Sync();
        Assert.Equal(expected, server.Count);
        Assert.Equal(expected, b.Vault.Entries().Count());
        if (!empty)
        {
            Assert.Equal("test", Assert.Single(b.Passwords.getAll()).Password);
            Assert.Equal("demo", Assert.Single(b.Cards.getAll()).BankName);
            Assert.Equal("synthetic note", Assert.Single(b.Notes.getAll()).Content);
            Assert.Equal(a.Vault.Entries().Select(x => x.Sync!.Revision), b.Vault.Entries().Select(x => x.Sync!.Revision));
        }
    }

    [Theory]
    [InlineData("passwords.dat", true)]
    [InlineData("cards.dat", true)]
    [InlineData("notes.dat", true)]
    [InlineData("cards.dat", false)]
    [InlineData("notes.dat", false)]
    public void Sp58ResumeOrUndoPartialInstall(string file, bool restore)
    {
        Legacy();
        var original = a.Vault.LocalPaths.Select(File.ReadAllBytes).ToArray();
        Migration().Prepare("profile", Migration().Inspect().Fingerprint);
        var token = manifest;
        FileWorker.TestingFailPointHook = (path, stage) =>
        {
            if (stage == AtomicWriteStage.BeforeCommit && Path.GetFileName(path) == file)
                throw new IOException("synthetic disk full");
        };
        try { Assert.Throws<IOException>(() => Migration().Replace("profile", false)); }
        finally { FileWorker.TestingFailPointHook = hook; }
        a.Restart();
        Assert.Equal(token, manifest);
        Assert.Throws<JournalRecoveryException>(() => Migration().Replace("different", restore));
        Migration().Replace("profile", restore);
        a.Restart();
        Assert.Equal(restore ? 3 : 0, Migration().Inspect().Legacy);
        if (restore) Assert.Equal(original, a.Vault.LocalPaths.Select(File.ReadAllBytes).ToArray());
        else Migration().CheckInstalled("profile");
        Assert.Empty(server);
    }

    [Fact]
    public void Sp58BackupCorruptionAndNewEditStopReplacement()
    {
        Legacy();
        var job = Migration();
        job.Prepare("profile", job.Inspect().Fingerprint);
        var copy = Directory.GetFiles(root.FullName, "original1", SearchOption.AllDirectories).Single();
        var bytes = File.ReadAllBytes(copy);
        File.WriteAllBytes(copy, [0]);
        Assert.Throws<JournalRecoveryException>(() => job.Replace("profile", false));
        File.WriteAllBytes(copy, bytes);
        a.Note("later");
        Assert.Throws<JournalRecoveryException>(() => job.Replace("profile", true));
        Assert.Equal(2, a.Notes.getAll().Count());
        Assert.Empty(server);
    }

    [Fact]
    public async Task Sp58MixedDirtyDeleteAndMissingHistory()
    {
        Legacy();
        a.Note("delete me");
        var note = a.Notes.getAll().Single(x => x.Sync is not null);
        a.Notes.RemoveAndSave(note.Id, note.Sync!.Revision);
        var original = Assert.Single(a.Vault.Entries()).Sync;
        var job = Migration();
        var preview = job.Inspect();
        Assert.Equal(1, preview.Deleted);
        job.Prepare("profile", preview.Fingerprint);
        job.Replace("profile", false);
        Assert.Equal(original!.Revision, a.Vault.Entries().Single(x => x.Sync!.Deleted).Sync!.Revision);
        await a.Sync();
        await b.Sync();
        Assert.Single(b.Notes.getAll());
        Assert.Contains(b.Vault.Entries(), row => row.Sync!.Deleted);
        await Reopen(true);
        await Assert.ThrowsAsync<JournalRecoveryException>(() => b.Sync());
        Assert.Single(b.Acks);
    }

    [Fact]
    public void Sp58CancellationPreservesOriginal()
    {
        Legacy();
        var job = Migration();
        var before = job.Inspect();
        using var stop = new CancellationTokenSource();
        int calls = 0;
        Assert.Throws<OperationCanceledException>(() => Migration(() =>
        {
            if (++calls == 5) stop.Cancel();
            stop.Token.ThrowIfCancellationRequested();
        }).Prepare("profile", before.Fingerprint));
        Assert.Null(manifest);
        Assert.Equal(before, job.Inspect());
    }

    [Theory]
    [InlineData(true, "cards.dat")]
    [InlineData(false, "notes.dat")]
    public async Task Sp58OpenDetailAfterFailedReplacement(bool deleted, string blocked)
    {
        await Reopen(true);
        a.Passwords.AddAndSave(new() { Id = 1, Title = "synthetic", Login = "user", Password = "prior" });
        a.Cards.AddAndSave(new() { Id = 1, Title = "test", CardNumber = "000000000000", BankName = "demo" });
        a.Note("start");
        await a.Sync();
        await b.Sync(viewer: true);
        var session = new VaultSessionService();
        session.MarkAuthenticated();
        using var list = new VaultViewModel(b.Passwords, b.Cards, b.Notes, session)
        {
            DispatchProjection = notify => notify()
        };
        await list.LoadVaultAsync();
        Assert.Contains(list.DisplayedItems, x => x.Title == "synthetic");
        var refreshed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        list.DisplayedItems.CollectionChanged += (_, _) =>
        {
            if (list.DisplayedItems.Count == (deleted ? 2 : 4) &&
                list.DisplayedItems.All(x => x.Title != "synthetic")) refreshed.TrySetResult();
        };
        var clipboard = new MockClipboardBackend();
        var delayed = new Queue<Action>();
        using var detail = new ItemDetailViewModel(b.Passwords, b.Cards, b.Notes, new SecureClipboardService(clipboard), session)
        {
            DispatchProjection = delayed.Enqueue
        };
        await detail.LoadItemAsync(1, VaultItemType.Password);
        Assert.Equal("prior", detail.Password);
        var item = Assert.Single(a.Passwords.getAll());
        if (deleted) a.Passwords.RemoveAndSave(item.Id, item.Sync!.Revision);
        else
        {
            item.Title = "replaced";
            item.Password = "changed";
            a.Passwords.UpdateAndSave(item, item.Sync!.Revision);
        }
        a.Cards.AddAndSave(new() { Id = 2, Title = "test", CardNumber = "000000000000", BankName = "new" });
        a.Note("new");
        await a.Sync();
        using (File.OpenRead(Path.Combine(root.FullName, "2", blocked)))
            await Assert.ThrowsAnyAsync<IOException>(() => b.Sync(viewer: true));
        Assert.Single(b.Acks);
        var pending = Assert.IsType<PendingSyncAcknowledgement>(b.Journal.ReadPendingAcknowledgement());
        Assert.NotEmpty(delayed);
        // Keep the UI notification queued while a copy is requested.
        detail.CopyPasswordCommand.Execute(null);
        Assert.NotEqual("prior", detail.Password);
        while (delayed.TryDequeue(out var notify)) notify();
        Assert.NotEqual("prior", clipboard.Content);
        await refreshed.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.DoesNotContain(list.DisplayedItems, x => x.Title == "synthetic");
        if (!deleted) Assert.Contains(list.DisplayedItems, x => x.Title == "replaced");
        await b.Sync(viewer: true);
        Assert.Equal(pending, b.Acks[1]);
        Assert.Null(b.Journal.ReadPendingAcknowledgement());
        Assert.Equal(deleted ? "" : "changed", Assert.Single(b.Passwords.Tracked()).Password);
    }

    [Fact]
    public void Sp58MissingOrReplacedWrapperPreservesSource()
    {
        Legacy();
        var path = Path.Combine(root.FullName, "1", "keys.dat");
        var before = File.ReadAllBytes(a.Vault.LocalPaths[0]);
        File.Copy(Path.Combine(root.FullName, "2", "keys.dat"), path, true);
        Assert.Throws<InvalidDataException>(() => Migration().Inspect());
        Assert.Null(manifest);
        Assert.Equal(before, File.ReadAllBytes(a.Vault.LocalPaths[0]));
    }

    [Fact]
    public void Sp58SealedBackupCannotRollback()
    {
        Legacy();
        var job = Migration();
        job.Prepare("synthetic", job.Inspect().Fingerprint);
        job.Replace("synthetic", false);
        job.SealInstallation("synthetic");
        a.Restart();
        Migration().CheckInstalled("synthetic");
        Assert.Throws<JournalRecoveryException>(() => Migration().Replace("synthetic", true));
        Assert.Equal(3, a.Vault.Dirty);
    }

    [Fact]
    public void Sp58LostManifestDoesNotAuthorizeRecovery()
    {
        Legacy();
        var job = Migration();
        job.Prepare("synthetic", job.Inspect().Fingerprint);
        manifest = null;
        Assert.Throws<JournalRecoveryException>(() => Migration().Replace("synthetic", false));
        Assert.Throws<JournalRecoveryException>(() => Migration().Replace("synthetic", true));
        Assert.Equal(3, job.Inspect().Legacy);
    }

    [Theory]
    [InlineData(100)]
    [InlineData(1000)]
    [InlineData(10000)]
    public void Sp58LocalScale(int count)
    {
        if (Environment.GetEnvironmentVariable("SP058_BENCH") != "1") count /= 100;
        a.Notes.TrackChanges = false;
        for (int i = 1; i <= count; i++) a.Notes.Add(new() { Id = i, Content = $"synthetic-{i}" });
        a.Notes.Save();
        a.Restart();
        var watch = Stopwatch.StartNew();
        var job = Migration();
        var preview = job.Inspect();
        job.Prepare("synthetic", preview.Fingerprint);
        job.Replace("synthetic", false);
        var install = watch.ElapsedMilliseconds;
        watch.Restart();
        a.Restart();
        Migration().CheckInstalled("synthetic");
        var reopened = watch.ElapsedMilliseconds;
        Assert.Equal(count, a.Vault.Dirty);
        watch.Restart();
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();
        Assert.Throws<OperationCanceledException>(() => Migration(cancel.Token.ThrowIfCancellationRequested).Inspect());
        Console.WriteLine($"SP058 records={count} install={install}ms reopen={reopened}ms cancel={watch.ElapsedMilliseconds}ms peak={Process.GetCurrentProcess().PeakWorkingSet64}");
    }

    [Fact]
    public async Task Sp58PreparedQueueReplayAndAckInventory()
    {
        int count = Environment.GetEnvironmentVariable("SP058_BENCH") == "1" ? 100 : 3;
        for (int i = 1; i <= count; i++) a.Note($"queue-{i}");
        a.LosePush = true;
        await Assert.ThrowsAsync<TimeoutException>(() => a.Sync());
        var first = Assert.Single(a.Pushes);
        a.Restart();
        var timer = Stopwatch.StartNew();
        await a.Sync();
        var elapsed = timer.ElapsedMilliseconds;
        Assert.Equal(first.BatchId, a.Pushes[1].BatchId);
        Assert.Equal(first.Body, a.Pushes[1].Body);
        Assert.Equal(count, a.Journal.Inventory().Accepted);
        Assert.Equal(count, server.Count);
        b.LoseAck = true;
        await Assert.ThrowsAsync<TimeoutException>(() => b.Sync(viewer: true));
        Assert.True(b.Journal.Inventory().Pending);
        b.Restart();
        await b.Sync(viewer: true);
        Assert.Equal(b.Acks[0], b.Acks[1]);
        Assert.Equal(count, b.Notes.getAll().Count());
        Console.WriteLine($"SP058 replay {count} {elapsed}ms");
    }

    [Fact]
    public async Task Sp58ExistingJournalAndLegacyFileRequireReconciliation()
    {
        a.Note("sent");
        await a.Sync();
        a.Notes.TrackChanges = false;
        a.Note("untracked");
        a.Restart();
        int reads = a.Reads;
        int pushes = a.Pushes.Count;
        await Assert.ThrowsAsync<JournalRecoveryException>(() => a.Sync());
        Assert.Equal(reads, a.Reads);
        Assert.Equal(pushes, a.Pushes.Count);
        Assert.Equal(2, a.Notes.getAll().Count());
        Assert.Throws<JournalRecoveryException>(() => Migration().Prepare("profile", Migration().Inspect().Fingerprint));
    }
}
