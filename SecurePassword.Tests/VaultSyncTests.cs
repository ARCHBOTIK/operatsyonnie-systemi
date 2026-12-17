using System.Buffers.Binary;
using System.Buffers.Text;
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecurePassword.SyncPrototype;
using SecurePassword.SyncStorage;
using SecurePassword.Views.History;
using SecurePassword.Views.Sync;
using Xunit;

namespace SecurePassword.Tests;

// Synthetic fault injection at the authenticated channel boundary. InstalledChecks
// additionally exercises the HTTP, enrollment and independent writer adapters.
public sealed class VaultSyncTests : IDisposable
{
    private readonly DirectoryInfo root = Directory.CreateTempSubdirectory("sp057-");
    private readonly byte[] key = RandomNumberGenerator.GetBytes(32);
    private readonly List<SyncRevision> server = [];
    private readonly Client a, b;
    private readonly Action<string, AtomicWriteStage>? hook = FileWorker.TestingFailPointHook;

    public VaultSyncTests()
    {
        var vault = Guid.NewGuid();
        a = new(root.FullName, vault, 1, key, server);
        b = new(root.FullName, vault, 2, key, server);
    }

    private sealed class Client : ISyncChannel
    {
        private readonly byte[] key;
        private readonly string directory;
        private readonly uint slot;
        private readonly List<SyncRevision> server;
        private readonly keyManager keys;
        internal SecureRepository<PasswordEntry> Passwords = null!;
        internal SecureRepository<CardEntry> Cards = null!;
        internal SecureRepository<NoteEntry> Notes = null!;
        internal VaultProjection Vault = null!;
        internal SyncJournal Journal = null!;
        internal bool LosePush, LoseAck, Denied, Offline;
        internal int Cursor, Reservations;
        internal List<PendingSyncBatch> Pushes = [];
        internal List<PendingSyncAcknowledgement> Acks = [];
        internal Func<SyncRevision, SyncRevision>? Mutate;
        public SyncScope Scope { get; }

        internal Client(string root, Guid vault, uint slot, byte[] key, List<SyncRevision> server)
        {
            this.slot = slot;
            this.key = key;
            this.server = server;
            Scope = new(new Uri("https://sync.example"), vault, Guid.NewGuid());
            directory = Directory.CreateDirectory(Path.Combine(root, slot.ToString())).FullName;
            keys = new(Path.Combine(directory, "keys.dat"));
            keys.CreateKeyFile("synthetic-vault-test");
            Restart();
        }

        internal void Restart()
        {
            Passwords = new(Path.Combine(directory, "passwords.dat"), keys) { TrackChanges = true };
            Cards = new(Path.Combine(directory, "cards.dat"), keys) { TrackChanges = true };
            Notes = new(Path.Combine(directory, "notes.dat"), keys) { TrackChanges = true };
            Vault = new(Passwords, Cards, Notes);
            Journal = new(Path.Combine(directory, "journal.sqlite"), Scope.Origin, Scope.Vault, Scope.Device);
        }

        internal void Note(string text) => Notes.AddAndSave(new() { Id = Notes.NextId(), Content = text });
        internal void Change(string text)
        {
            var n = Notes.getAll().Single();
            Notes.UpdateAndSave(new() { Id = n.Id, Content = text }, n.Sync!.Revision);
        }

        internal async Task<VaultSyncResult> Sync(ReviewPlan? plan = null, uint epoch = 1)
        {
            using var active = new ActiveSyncEpoch(key, epoch, () => 1, 1);
            return await new VaultSync(Journal, this, Vault, active, Reserve, active.RequireCurrent).RunAsync(default, plan);
        }

        private Task<byte[]> Reserve(CancellationToken ct)
        {
            if (Offline) throw new NonceReservationUnavailableException();
            byte[] nonce = new byte[12];
            BinaryPrimitives.WriteUInt32BigEndian(nonce, slot);
            BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4), (ulong)++Reservations);
            return Task.FromResult(nonce);
        }

        public Task<SyncPushReceipt> SendAsync(PendingSyncBatch batch, CancellationToken ct)
        {
            if (Denied) throw new HttpRequestException(null, null, HttpStatusCode.Forbidden);
            Pushes.Add(batch);
            foreach (var r in JsonSerializer.Deserialize(batch.Body, SyncStorageJson.Default.SyncPushBody)!.Changes)
                if (server.All(x => x.OperationId != r.OperationId)) server.Add(r);
            if (LosePush) { LosePush = false; throw new TimeoutException(); }
            return Task.FromResult(new SyncPushReceipt(batch.BatchId, batch.Operations));
        }

        public Task<SyncPullPage> ReadAsync(CancellationToken ct)
        {
            var rows = server.Skip(Cursor).Take(100).Select(x => Mutate?.Invoke(x) ?? x).ToArray();
            int end = Cursor + rows.Length;
            return Task.FromResult(new SyncPullPage(1, rows, $"page{end}", end < server.Count));
        }

        public Task<AcknowledgementResult> AcknowledgeAsync(PendingSyncAcknowledgement ack, CancellationToken ct)
        {
            Acks.Add(ack);
            Cursor = int.Parse(ack.Cursor[4..]);
            if (LoseAck) { LoseAck = false; throw new TimeoutException(); }
            return Task.FromResult(AcknowledgementResult.Committed);
        }
    }

    [Fact]
    public async Task BothDirectionsAndAllCategoriesReopenWithoutEcho()
    {
        a.Note("synthetic-body");
        a.Passwords.AddAndSave(new() { Id = 1, Title = "synthetic", Login = "user", Password = "first" });
        a.Cards.AddAndSave(new() { Id = 1, Title = "test", CardNumber = "000000000000", BankName = "demo" });
        a.Restart();
        Assert.Equal(3, a.Vault.Dirty);
        Assert.Equal(3, (await a.Sync()).Confirmed);
        int notifications = 0;
        b.Notes.Projected += () => notifications++;
        await b.Sync();
        Assert.Equal(1, notifications);
        b.Restart();
        Assert.Equal("synthetic-body", b.Notes.getAll().Single().Content);
        var p = Assert.Single(b.Passwords.getAll());
        var c = Assert.Single(b.Cards.getAll());
        Assert.Equal("demo", c.BankName);
        b.Passwords.UpdateAndSave(new() { Id = p.Id, Title = p.Title, Login = p.Login, Password = "updated" }, p.Sync!.Revision);
        b.Cards.UpdateAndSave(new() { Id = c.Id, Title = c.Title, CardNumber = c.CardNumber, BankName = "updated" }, c.Sync!.Revision);
        b.Change("updated");
        b.Note("reverse");
        await b.Sync();
        await a.Sync();
        a.Restart();
        Assert.Equal("updated", Assert.Single(a.Passwords.getAll()).Password);
        Assert.Equal("updated", Assert.Single(a.Cards.getAll()).BankName);
        Assert.Equal(["reverse", "updated"], a.Notes.getAll().Select(x => x.Content).Order());
        Assert.Equal(7, server.Count);
        Assert.Equal(0, a.Vault.Dirty);
    }

    [Fact]
    public async Task OfflineRestartAndUncertainSealingKeepEncryptedDirtyIntent()
    {
        a.Note("non-public-synthetic-marker");
        a.Offline = true;
        await Assert.ThrowsAsync<NonceReservationUnavailableException>(() => a.Sync());
        Assert.Empty(server);
        Assert.Equal(0, a.Journal.PendingCount);
        a.Restart();
        a.Offline = false;
        FileWorker.TestingFailPointHook = (path, stage) =>
        {
            if (stage == AtomicWriteStage.BeforeCommit && path.EndsWith("notes.dat")) throw new IOException();
        };
        await Assert.ThrowsAsync<IOException>(() => a.Sync());
        Assert.Equal(1, a.Journal.PendingCount);
        Assert.Equal(1, a.Vault.Dirty);
        FileWorker.TestingFailPointHook = hook;
        a.Restart();
        await a.Sync();
        Assert.Equal(1, a.Reservations);
        Assert.Single(server);
        foreach (var f in root.GetFiles("*", SearchOption.AllDirectories))
            Assert.DoesNotContain("non-public-synthetic-marker", Encoding.UTF8.GetString(File.ReadAllBytes(f.FullName)));
    }

    [Fact]
    public async Task NewOfflineEditBeforeRecoveryInheritsAlreadySealedParent()
    {
        a.Note("first");
        FileWorker.TestingFailPointHook = (path, stage) =>
        {
            if (stage == AtomicWriteStage.BeforeCommit && path.EndsWith("notes.dat")) throw new IOException();
        };
        await Assert.ThrowsAsync<IOException>(() => a.Sync());
        FileWorker.TestingFailPointHook = hook;
        a.Restart();
        a.Change("second");
        a.Change("third");
        a.Restart();
        await a.Sync();
        Assert.Equal(2, server.Count);
        Assert.Equal(server[0].RevisionId, Assert.Single(server[1].ParentRevisions));
        await b.Sync();
        Assert.Equal("third", Assert.Single(b.Notes.getAll()).Content);
    }

    [Fact]
    public async Task LostPushRevokeAndRotationNeverDiscardOrReseal()
    {
        a.Note("one");
        a.LosePush = true;
        await Assert.ThrowsAsync<TimeoutException>(() => a.Sync());
        var original = Assert.Single(a.Pushes);
        a.Restart();
        a.Denied = true;
        await Assert.ThrowsAsync<HttpRequestException>(() => a.Sync());
        Assert.Equal(1, a.Journal.PendingCount);
        a.Denied = false;
        a.Note("two");
        await Assert.ThrowsAsync<EpochChangedException>(() => a.Sync(epoch: 2));
        Assert.Single(a.Pushes);
        Assert.Equal(1, a.Reservations);
        Assert.Equal(1, a.Vault.Dirty);
        await a.Sync();
        Assert.Equal(original.Body, a.Pushes[1].Body);
        Assert.Equal(original.BatchId, a.Pushes[1].BatchId);
        Assert.Equal(2, server.Count);
        Assert.Equal(2, a.Reservations);
    }

    [Fact]
    public async Task FailedProjectionThenLostAckRetriesOnlyAfterDurableApply()
    {
        a.Note("survives");
        await a.Sync();
        FileWorker.TestingFailPointHook = (path, stage) =>
        {
            if (stage == AtomicWriteStage.BeforeCommit && path.EndsWith("notes.dat")) throw new IOException();
        };
        await Assert.ThrowsAsync<IOException>(() => b.Sync());
        Assert.Empty(b.Acks);
        var saved = b.Journal.ReadPendingAcknowledgement();
        Assert.NotNull(saved);
        FileWorker.TestingFailPointHook = hook;
        b.Restart();
        b.LoseAck = true;
        await Assert.ThrowsAsync<TimeoutException>(() => b.Sync());
        b.Restart();
        Assert.Equal("survives", Assert.Single(b.Notes.getAll()).Content);
        await b.Sync();
        Assert.Equal(saved, b.Acks[0]);
        Assert.Equal(saved, b.Acks[1]);
        Assert.Null(b.Journal.ReadPendingAcknowledgement());
        Assert.Single(b.Notes.getAll());
    }

    [Fact]
    public async Task ConcurrentEditsRequireExplicitReviewAndTombstoneSurvivesReplay()
    {
        a.Note("base");
        await a.Sync();
        await b.Sync();
        a.Change("left");
        b.Change("right");
        await a.Sync();
        var conflict = (await b.Sync()).Review!;
        Assert.Equal(2, conflict.Heads.Count);
        Assert.Equal("right", b.Notes.getAll().Single().Content);
        var plan = ConflictReview.Make(conflict, ReviewAction.KeepVersion, server[1].RevisionId);
        await b.Sync(plan);
        await a.Sync();
        Assert.Equal("left", b.Notes.getAll().Single().Content);
        var n = a.Notes.getAll().Single();
        a.Notes.RemoveAndSave(n.Id, n.Sync!.Revision);
        await a.Sync();
        await b.Sync();
        b.Restart();
        b.Cursor = 0;
        await b.Sync();
        Assert.Empty(b.Notes.getAll());
        Assert.True(b.Notes.Tracked().Single().Sync!.Deleted);
        b.Note("fresh");
        Assert.NotEqual(n.Sync.Record, b.Notes.getAll().Single().Sync!.Record);
    }

    [Fact]
    public async Task ExplicitMergeCombinesReviewedFieldsOnly()
    {
        a.Note("start");
        await a.Sync();
        await b.Sync();
        var n = a.Notes.getAll().Single();
        a.Notes.UpdateAndSave(new() { Id = n.Id, Title = "a", Content = "left" }, n.Sync!.Revision);
        b.Change("right");
        await a.Sync();
        var review = (await b.Sync()).Review!;
        var plan = ConflictReview.Make(review, ReviewAction.MergeFields, selected:
            ConflictReview.Fields(review.Kind).ToDictionary(x => x,
                x => x == RecordField.Title ? server[1].RevisionId : server[2].RevisionId));
        await b.Sync(plan);
        await a.Sync();
        var result = Assert.Single(a.Notes.getAll());
        Assert.Equal("a", result.Title);
        Assert.Equal("right", result.Content);
        await Assert.ThrowsAsync<InvalidDataException>(() => a.Sync(plan));
    }

    [Fact]
    public async Task EditAndDeleteRaceKeepsBothLeaves()
    {
        a.Note("base");
        await a.Sync();
        await b.Sync();
        b.Change("offline");
        var prior = a.Notes.getAll().Single();
        a.Notes.RemoveAndSave(prior.Id, prior.Sync!.Revision);
        await a.Sync();
        var review = (await b.Sync()).Review!;
        Assert.Single(review.Versions, x => x.Deleted);
        Assert.Equal(2, review.Heads.Count);
        await b.Sync(ConflictReview.Make(review, ReviewAction.KeepVersion, review.Versions.Single(x => x.Deleted).Revision));
        await a.Sync();
        Assert.Empty(a.Notes.getAll());
        Assert.Empty(b.Notes.getAll());
    }

    [Theory]
    [InlineData("tag")]
    [InlineData("operation")]
    [InlineData("parents")]
    [InlineData("epoch")]
    [InlineData("scope")]
    public async Task TamperRollsBackWholePageAndPreventsAck(string attack)
    {
        a.Note("first");
        a.Note("second");
        await a.Sync();
        b.Mutate = r => r != server.Last() ? r : attack switch
        {
            "tag" => r with { Envelope = r.Envelope[..20] + (r.Envelope[20] == 'A' ? 'B' : 'A') + r.Envelope[21..] },
            "operation" => r with { OperationId = Guid.NewGuid() },
            "parents" => r with { ParentRevisions = [Guid.NewGuid()] },
            "epoch" => r with { KeyEpoch = 2 },
            _ => r with { RecordId = Guid.NewGuid() }
        };
        await Assert.ThrowsAnyAsync<Exception>(() => b.Sync());
        Assert.Empty(b.Journal.AllHeads());
        Assert.Empty(b.Acks);
        Assert.Empty(b.Notes.getAll());
    }

    [Fact]
    public async Task PreparedBatchAndDirtyEditSurviveLossOfTheActiveKey()
    {
        a.Note("pending");
        a.LosePush = true;
        await Assert.ThrowsAsync<TimeoutException>(() => a.Sync());
        var saved = Assert.Single(a.Pushes);
        a.Change("offline");
        a.Restart();
        using var lost = new ActiveSyncEpoch(key, 1, () => null, 1);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            new VaultSync(a.Journal, a, a.Vault, lost, null, () => { }).RunAsync(default));
        a.Restart();
        Assert.Equal(saved.Body, a.Journal.PreparePush()!.Body);
        Assert.Equal("offline", a.Notes.getAll().Single().Content);
        Assert.Equal(1, a.Vault.Dirty);
        Assert.Single(a.Pushes);
        Assert.Equal(1, a.Reservations);
    }

    // Measure a pre-sealed outbox independently of network and authority latency.
    // Set SP057_MEASURE to an empty results directory to include the larger sizes.
    [Fact]
    public async Task SealedQueueProjectionAndColdAckRecovery()
    {
        var output = Environment.GetEnvironmentVariable("SP057_MEASURE");
        foreach (var size in output is null ? new[] { 100 } : new[] { 100, 1000, 10000 })
        {
            var rows = new List<SyncRevision>();
            var client = new Client(root.CreateSubdirectory($"scale-{size}").FullName, Guid.NewGuid(), 3, key, rows);
            var sw = Stopwatch.StartNew();
            var process = Process.GetCurrentProcess();
            void Measure(string stage)
            {
                var elapsed = sw.ElapsedMilliseconds;
                process.Refresh();
                if (output is not null)
                    File.AppendAllText(Path.Combine(output, "scale.csv"),
                        $"{size},{stage},{elapsed},{process.WorkingSet64},{process.PeakWorkingSet64},{GC.GetTotalMemory(false)}\n");
                sw.Restart();
            }
            // Unique test-only writer per synthetic scope, with a separate random key.
            var testKey = RandomNumberGenerator.GetBytes(32);
            using var epoch = new ActiveSyncEpoch(testKey, 1, () => 1, 1);
            for (int i = 1; i <= size; ++i)
            {
                var op = Guid.NewGuid();
                var record = Guid.NewGuid();
                var revision = Guid.NewGuid();
                var nonce = new byte[12];
                BinaryPrimitives.WriteUInt32BigEndian(nonce, 3);
                BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4), (ulong)i);
                var value = new VaultValue($"synthetic-{i}", [new string('x', 128)], DateTime.UtcNow, DateTime.UtcNow, null, null);
                var bytes = JsonSerializer.SerializeToUtf8Bytes(new VaultEvent("note", "create", [], value, op), VaultEventJson.Default.VaultEvent);
                var box = global::SyncPrototype.SyncEnvelope.Encrypt(testKey, new(client.Scope.Vault, record, revision, 1), bytes, nonce);
                client.Journal.CommitLocal(new(op, record, revision, [], 1,
                    Base64Url.EncodeToString((byte[])[1, .. nonce, .. box.Tag, .. box.Ciphertext])));
            }
            CryptographicOperations.ZeroMemory(testKey);
            Measure("seal_and_commit");
            client.Restart();
            var exchange = new SyncExchange(client.Journal, client, _ => throw new InvalidOperationException());
            int sent = 0;
            while (client.Journal.PendingCount > 0) sent += await exchange.FlushAsync(default);
            Assert.Equal(size, sent);
            Assert.Equal(size, rows.Count);
            Assert.Equal(size / 100, client.Pushes.Count);
            Measure("drain");
            client.Cursor = size;
            client.LoseAck = true;
            Task<VaultSyncResult> Project() =>
                new VaultSync(client.Journal, client, client.Vault, epoch, null, epoch.RequireCurrent).RunAsync(default);
            await Assert.ThrowsAsync<TimeoutException>(Project);
            Assert.Equal(size, client.Notes.getAll().Count());
            Assert.NotNull(client.Journal.ReadPendingAcknowledgement());
            Measure("project");
            client.Restart();
            Assert.Equal(0, (await Project()).Pending);
            Assert.Equal(size, client.Notes.getAll().Count());
            Assert.Equal(client.Acks[0], client.Acks[1]);
            Assert.Null(client.Journal.ReadPendingAcknowledgement());
            Measure("reopen_and_recover");
            process.Dispose();
        }
    }

    [Fact]
    public async Task MultipleBatchesDrainAndReplayIsIdempotent()
    {
        for (int i = 0; i < 101; ++i) a.Note("item-" + i);
        Assert.Equal(101, (await a.Sync()).Confirmed);
        Assert.Equal([100, 1], a.Pushes.Select(x => x.Operations.Length));
        await b.Sync();
        Assert.Equal(2, b.Acks.Count);
        b.Cursor = 0;
        await b.Sync();
        Assert.Equal(101, b.Notes.getAll().Count());
        Assert.Empty(b.Pushes);
    }

    public void Dispose()
    {
        FileWorker.TestingFailPointHook = hook;
        CryptographicOperations.ZeroMemory(key);
        root.Delete(true);
    }
}
