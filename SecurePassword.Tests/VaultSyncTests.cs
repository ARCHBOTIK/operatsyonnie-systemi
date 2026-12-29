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
public sealed partial class VaultSyncTests : IDisposable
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
        internal int Cursor, Reservations, Reads;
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

        internal VaultMigration Migration(Func<string?> read, Action<string> write, Action? check = null) =>
            new(Vault, keys, directory, read, write, check ?? (() => { }));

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

        internal void LegacyNote()
        {
            var path = Path.Combine(directory, "notes.dat");
            var bytes = EncryptionFunctions.DecryptData(keys.GetDEK(), File.ReadAllBytes(path));
            try
            {
                var json = System.Text.Json.Nodes.JsonNode.Parse(bytes)!.AsArray();
                var row = json.Single()!;
                row["Sync"]!.AsObject().Remove("ReadOnly");
                row["Content"] = "old altered projection";
                var old = JsonSerializer.SerializeToUtf8Bytes(json);
                try { File.WriteAllBytes(path, EncryptionFunctions.EncryptData(keys.GetDEK(), old)); }
                finally { CryptographicOperations.ZeroMemory(old); }
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }

        internal int? StopBeforeReservation;
        internal async Task<VaultSyncResult> Sync(ReviewPlan? plan = null, uint epoch = 1, bool viewer = false)
        {
            using var active = new ActiveSyncEpoch(key, epoch, () => 1, 1);
            return await new VaultSync(Journal, this, Vault, active, viewer ? null : Reserve, active.RequireCurrent).RunAsync(default, plan);
        }

        private Task<byte[]> Reserve(CancellationToken ct)
        {
            if (Offline || StopBeforeReservation == Reservations + 1) throw new NonceReservationUnavailableException();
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
            Reads++;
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

    // Independent wire fixture, including revisions produced before SP-057.1.
    private SyncRevision Incoming(Guid record, Guid[] parents, string? content)
    {
        var op = Guid.NewGuid();
        var rev = Guid.NewGuid();
        byte[] nonce = new byte[12];
        BinaryPrimitives.WriteUInt32BigEndian(nonce, 200);
        BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4), (ulong)server.Count + 1);
        var data = new VaultEvent("note", content is null ? "delete" : parents.Length == 1 ? "update" : "resolve",
            parents, content is null ? null : new("test", [content], DateTime.UtcNow, DateTime.UtcNow, null, null), op);
        var box = global::SyncPrototype.SyncEnvelope.Encrypt(key, new(a.Scope.Vault, record, rev, 1),
            JsonSerializer.SerializeToUtf8Bytes(data, VaultEventJson.Default.VaultEvent), nonce);
        return new(op, record, rev, parents, 1, Base64Url.EncodeToString((byte[])[1, .. nonce, .. box.Tag, .. box.Ciphertext]));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RemediationMergedDeletesSurviveReplayAndLostAck(bool alreadySent)
    {
        a.Note("start");
        await a.Sync();
        await b.Sync();
        foreach (var client in new[] { a, b })
        {
            var n = client.Notes.getAll().Single();
            client.Notes.RemoveAndSave(n.Id, n.Sync!.Revision);
        }
        await a.Sync();
        var review = (await b.Sync()).Review!;
        var parents = review.Heads.ToArray();
        if (alreadySent) server.Add(Incoming(review.Record, parents, null));
        b.Restart();
        b.LoseAck = true;
        await Assert.ThrowsAsync<TimeoutException>(() => b.Sync(alreadySent ? null :
            ConflictReview.Make(review, ReviewAction.KeepVersion, parents[1])));
        Assert.Equal(4, server.Count);
        a.Note("next");
        foreach (var client in new[] { a, b, new Client(root.FullName, a.Scope.Vault, 3, key, server) })
        {
            client.Restart();
            await client.Sync();
            client.Cursor = 0;
            await client.Sync();
            Assert.Equal(5, client.Cursor);
            Assert.Equal("next", Assert.Single(client.Notes.getAll()).Content);
            Assert.Equal(parents.Order(), Assert.Single(client.Journal.ReadHeads(review.Record)).ParentRevisions.Order());
            Assert.All(parents, id => Assert.NotNull(client.Journal.Find(id)));
        }
        server.Add(Incoming(review.Record, parents, "forbidden"));
        b.Restart();
        await Assert.ThrowsAsync<InvalidDataException>(() => b.Sync());
        Assert.Equal(5, b.Cursor);
        Assert.True(b.Notes.Tracked().Single(x => x.Sync!.Record == review.Record).Sync!.Deleted);
    }

    [Theory]
    [InlineData(8, false)]
    [InlineData(9, false)]
    [InlineData(17, true)]
    public async Task RemediationAllReviewedParentsRemainReachable(int count, bool interrupt)
    {
        a.Note("start");
        await a.Sync();
        var original = server.Single();
        for (int i = 0; i < count; ++i)
            server.Add(Incoming(original.RecordId, [original.RevisionId], i % 3 == 0 ? null : $"v{i}"));
        var snapshot = (await b.Sync()).Review!;
        var plan = ConflictReview.Make(snapshot, ReviewAction.KeepVersion, server[2].RevisionId);
        if (interrupt)
        {
            b.StopBeforeReservation = 2;
            await Assert.ThrowsAsync<NonceReservationUnavailableException>(() => b.Sync(plan));
            b.Restart();
            Assert.Equal(count - 7, b.Journal.ReadHeads(original.RecordId).Count);
            b.StopBeforeReservation = null;
            server.Add(Incoming(original.RecordId, [original.RevisionId], "late"));
            var fresh = (await b.Sync()).Review!;
            Assert.Equal(count - 6, fresh.Heads.Count);
            await Assert.ThrowsAsync<InvalidDataException>(() => b.Sync(plan));
            plan = ConflictReview.Make(fresh, ReviewAction.KeepVersion, fresh.Versions.Single(x => x.Source == VersionSource.ThisDevice).Revision);
        }
        await b.Sync(plan);
        b.Restart();
        await b.Sync();
        await a.Sync();
        Assert.Equal("v1", Assert.Single(a.Notes.getAll()).Content);
        var head = Assert.Single(a.Journal.AllHeads());
        Assert.Equal(head.RevisionId, Assert.Single(b.Journal.AllHeads()).RevisionId);
        HashSet<Guid> visited = [];
        void Visit(Guid id)
        {
            if (!visited.Add(id)) return;
            var revision = a.Journal.Find(id)!;
            Assert.InRange(revision.ParentRevisions.Length, 0, 8);
            foreach (var parent in revision.ParentRevisions) Visit(parent);
        }
        Visit(head.RevisionId);
        Assert.True(visited.SetEquals(server.Select(x => x.RevisionId)));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(0)]
    [InlineData(1)]
    public async Task RemediationSizeBoundaryPreservesOtherTraffic(int delta)
    {
        a.Note("remote");
        await a.Sync();
        var n = new NoteEntry { Id = 1, Content = "ы🗝\"\n" };
        b.Notes.AddAndSave(n);
        var data = new VaultEvent("note", "create", [], VaultProjection.Value(n), Guid.NewGuid());
        int size = JsonSerializer.SerializeToUtf8Bytes(data, VaultEventJson.Default.VaultEvent).Length;
        n.Content += new string('x', global::SyncPrototype.SyncEnvelope.MaxPlaintext + delta - size);
        b.Notes.Save();
        b.Note("short");
        b.Restart();
        var result = await b.Sync();
        Assert.Equal(delta > 0 ? 1 : 0, result.Pending);
        Assert.Equal(result.Pending, result.Oversized);
        Assert.Equal(delta > 0, VaultSync.ExceedsLimit(b.Notes.GetItemById(1)!));
        Assert.Equal(delta > 0 ? 1 : 2, b.Reservations);
        b.Restart();
        await b.Sync();
        Assert.Equal(n.Content, b.Notes.GetItemById(1)!.Content);
        Assert.Contains(b.Notes.getAll(), x => x.Content == "remote");
        if (delta > 0)
        {
            Assert.Equal(1, b.Vault.Dirty);
            b.Notes.UpdateAndSave(new() { Id = 1, Content = "shortened" }, n.Sync!.Revision);
            b.Restart();
            await b.Sync();
            await b.Sync();
        }
        Assert.Equal(2, b.Reservations);
        Assert.Equal(3, server.Count);
        Assert.Single(server, x => x.RecordId == n.Sync!.Record);
    }

    [Fact]
    public async Task RemediationViewerReadsWithoutUploadingLocalEdits()
    {
        b.Note("before");
        a.Note("remote");
        await a.Sync();
        b.Restart();
        await b.Sync(viewer: true);
        b.Note("after");
        a.Change("updated");
        await a.Sync();
        b.Restart();
        await b.Sync(viewer: true);
        Assert.Contains(b.Notes.getAll(), x => x.Content == "updated");
        var n = a.Notes.getAll().Single();
        a.Notes.RemoveAndSave(n.Id, n.Sync!.Revision);
        await a.Sync();
        b.Restart();
        await b.Sync(viewer: true);
        Assert.Equal(["after", "before"], b.Notes.getAll().Select(x => x.Content).Order());
        Assert.Equal(2, b.Vault.Dirty);
        Assert.Equal(3, b.Cursor);
        Assert.Empty(b.Pushes);
        Assert.Equal(0, b.Reservations);
    }

    [Fact]
    public async Task RemediationViewerRetainsLocalVariantAndPreparedBatch()
    {
        a.Note("start");
        await a.Sync();
        await b.Sync();
        b.Change("variant");
        a.Change("remote");
        await a.Sync();
        b.Restart();
        Assert.True((await b.Sync(viewer: true)).Viewer);
        b.Restart();
        var remote = b.Notes.getAll().Single(x => x.Content == "remote");
        Assert.True(remote.Sync!.ReadOnly);
        Assert.Throws<InvalidOperationException>(() => b.Notes.UpdateAndSave(new() { Id = remote.Id, Content = "edit" }, remote.Sync.Revision));
        Assert.Throws<InvalidOperationException>(() => b.Notes.RemoveAndSave(remote.Id, remote.Sync.Revision));
        var n = Assert.Single(a.Notes.getAll());
        a.Notes.RemoveAndSave(n.Id, n.Sync!.Revision);
        await a.Sync();
        await b.Sync(viewer: true);
        b.Restart();
        Assert.Equal("variant", Assert.Single(b.Notes.getAll()).Content);
        Assert.Equal(1, b.Vault.Dirty);
        Assert.Empty(b.Pushes);
        Assert.Equal(0, b.Reservations);

        a.Note("unsent");
        a.Denied = true;
        await Assert.ThrowsAsync<HttpRequestException>(() => a.Sync());
        var prepared = a.Journal.PreparePush()!;
        a.Restart();
        int pushes = a.Pushes.Count;
        int reservations = a.Reservations;
        await a.Sync(viewer: true);
        Assert.Equal(pushes, a.Pushes.Count);
        Assert.Equal(reservations, a.Reservations);
        Assert.Equal(prepared.Body, a.Journal.PreparePush()!.Body);
    }

    [Fact]
    public async Task RemediationOversizedEditDoesNotAckUnprojectedReplacement()
    {
        a.Note("base");
        await a.Sync();
        await b.Sync();
        b.Change(new string('x', 262144));
        b.Restart();
        Assert.Equal(1, (await b.Sync()).Oversized);
        a.Change("competing");
        a.Note("independent");
        await a.Sync();
        int acks = b.Acks.Count;
        FileWorker.TestingFailPointHook = (path, stage) =>
        {
            if (stage == AtomicWriteStage.BeforeCommit && path.EndsWith("notes.dat")) throw new IOException();
        };
        await Assert.ThrowsAsync<IOException>(() => b.Sync());
        FileWorker.TestingFailPointHook = hook;
        Assert.Equal(acks, b.Acks.Count);
        b.Restart();
        Assert.NotNull(b.Journal.ReadPendingAcknowledgement());
        Assert.Equal(262144, Assert.Single(b.Notes.getAll()).Content.Length);
        Assert.Equal(0, b.Reservations);
        Assert.Equal(1, (await b.Sync()).Oversized);
        Assert.Null(b.Journal.ReadPendingAcknowledgement());
        b.Restart();
        var variant = b.Notes.getAll().Single(x => x.Sync!.Dirty);
        Assert.Equal(262144, variant.Content.Length);
        Assert.Contains(b.Notes.getAll(), x => x.Content == "independent");
        Assert.True(b.Notes.getAll().Single(x => x.Content == "competing").Sync!.ReadOnly);
        b.Notes.UpdateAndSave(new() { Id = variant.Id, Content = "shorter" }, variant.Sync!.Revision);
        var review = (await b.Sync()).Review!;
        Assert.Equal(2, review.Heads.Count);
        Assert.Equal(1, b.Reservations);
        await b.Sync(ConflictReview.Make(review, ReviewAction.KeepVersion,
            review.Versions.Single(x => x.Source == VersionSource.ThisDevice).Revision));
        b.Restart();
        Assert.Equal(["independent", "shorter"], b.Notes.getAll().Select(x => x.Content).Order());
    }

    [Fact]
    public async Task RemediationFieldMergeStartsWithSelectedSources()
    {
        a.Note("base");
        await a.Sync();
        for (int i = 1; i <= 17; i++)
            server.Add(Incoming(server[0].RecordId, [server[0].RevisionId], $"field-{i}"));
        var review = (await b.Sync()).Review!;
        var origins = ConflictReview.Fields(review.Kind).Select((field, i) => (field, i))
            .ToDictionary(x => x.field, x => review.Heads[16 - x.i]);
        var selected = server.FindIndex(x => x.RevisionId == origins[RecordField.Note]);
        await b.Sync(ConflictReview.Make(review, ReviewAction.MergeFields, selected: origins));
        Assert.All(origins.Values, id => Assert.Contains(id, server[18].ParentRevisions));
        b.Restart();
        await b.Sync();
        Assert.Equal($"field-{selected}", Assert.Single(b.Notes.getAll()).Content);
        Assert.Single(b.Journal.AllHeads());
    }

    [Fact]
    public async Task RemediationStageRejectsAHeadAddedDuringReservation()
    {
        a.Note("start");
        await a.Sync();
        var first = server.Single();
        for (int i = 0; i < 9; i++)
            server.Add(Incoming(first.RecordId, [first.RevisionId], $"v{i}"));
        var snapshot = (await b.Sync()).Review!;
        var plan = ConflictReview.Make(snapshot, ReviewAction.KeepVersion, server[1].RevisionId);
        using var active = new ActiveSyncEpoch(key, 1, () => 1, 1);
        Task<byte[]> Race(CancellationToken ct)
        {
            var late = Incoming(first.RecordId, [first.RevisionId], "late");
            b.Journal.CommitPull(new(1, [late], "race", false), _ => { });
            return Task.FromResult<byte[]>([0,0,0,2,0,0,0,0,0,0,0,1]);
        }
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            new VaultSync(b.Journal, b, b.Vault, active, Race, active.RequireCurrent).RunAsync(default, plan));
        b.Restart();
        Assert.Equal(10, b.Journal.AllHeads().Count);
        Assert.Equal(0, b.Journal.PendingCount);
        Assert.Empty(b.Pushes);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Sp572LargePageIsAtomicAndReplaysAfterProjectionFailure(bool viewer)
    {
        for (int i = 0; i < 9; i++) a.Note($"initial-{i}");
        await a.Sync();
        await b.Sync();
        foreach (var n in b.Notes.getAll().OrderBy(x => x.Id))
            b.Notes.UpdateAndSave(new() { Id = n.Id, Content = n.Id == 9 ? "short" : new string('x', 245000) },
                n.Sync!.Revision);
        await b.Sync();
        Assert.Equal(18, server.Count);
        a.Restart();
        FileWorker.TestingFailPointHook = (path, stage) =>
        {
            if (stage == AtomicWriteStage.BeforeCommit && path.EndsWith("notes.dat")) throw new IOException();
        };
        await Assert.ThrowsAsync<IOException>(() => a.Sync(viewer: viewer));
        FileWorker.TestingFailPointHook = hook;
        Assert.Equal(9, a.Cursor);
        Assert.Single(a.Acks);
        var pending = Assert.IsType<PendingSyncAcknowledgement>(a.Journal.ReadPendingAcknowledgement());
        a.Restart();
        await a.Sync(viewer: viewer);
        Assert.Single(a.Acks, ack => ack == pending);
        Assert.Equal(18, a.Cursor);
        a.Cursor = 0; // Replay also exercises parents inside the page.
        a.Restart();
        await a.Sync(viewer: viewer);
        Assert.Null(a.Journal.ReadPendingAcknowledgement());
        Assert.Equal(9, a.Journal.AllHeads().Count);
        Assert.Equal(8, a.Notes.getAll().Count(x => x.Content.Length == 245000));
        Assert.Equal(server.Last().RecordId, Assert.Single(a.Notes.getAll(), x => x.Content == "short").Sync!.Record);
        Assert.All(a.Notes.getAll(), x => Assert.Equal(viewer, x.Sync!.ReadOnly));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public async Task Sp572LargeJoinKeepsAllBranches(int stop)
    {
        a.Note("base");
        await a.Sync();
        var basis = server[0];
        for (int i = 0; i < 9; i++)
            server.Add(Incoming(basis.RecordId, [basis.RevisionId], new string((char)('a' + i), 261600)));
        var snapshot = (await b.Sync()).Review!;
        var plan = ConflictReview.Make(snapshot, ReviewAction.KeepVersion, server[9].RevisionId);
        if (stop > 0)
        {
            b.StopBeforeReservation = stop;
            await Assert.ThrowsAsync<NonceReservationUnavailableException>(() => b.Sync(plan));
            b.Restart();
            Assert.Equal(stop == 1 ? 9 : 4, b.Journal.AllHeads().Count);
            b.StopBeforeReservation = null;
            server.Add(Incoming(basis.RecordId, [basis.RevisionId], "late"));
            var fresh = (await b.Sync()).Review!;
            await Assert.ThrowsAsync<InvalidDataException>(() => b.Sync(plan));
            plan = ConflictReview.Make(fresh, ReviewAction.KeepVersion, stop == 1 ? server[9].RevisionId :
                fresh.Versions.Single(x => x.Source == VersionSource.ThisDevice).Revision);
        }
        await b.Sync(plan);
        b.Restart();
        await b.Sync();
        var joins = server.Where(x => x.ParentRevisions.Length > 1).ToArray();
        Assert.Equal(new[] { 6, stop == 0 ? 4 : 5 }, joins.Select(x => x.ParentRevisions.Length));
        Assert.Equal(2, b.Reservations);
        Assert.Contains(server[9].RevisionId, joins[0].ParentRevisions);
        Assert.True(joins.SelectMany(x => x.ParentRevisions).ToHashSet().SetEquals(server.Skip(1).SkipLast(1).Select(x => x.RevisionId)));
        Assert.Single(b.Journal.AllHeads());
        Assert.Equal(new string('i', 261600), Assert.Single(b.Notes.getAll()).Content);
    }

    [Fact]
    public async Task Sp572ImpossibleJoinPreservesBothVersions()
    {
        a.Note("base");
        await a.Sync();
        var basis = server[0];
        server.Add(Incoming(basis.RecordId, [basis.RevisionId], new string('x', 261810)));
        server.Add(Incoming(basis.RecordId, [basis.RevisionId], "small"));
        var review = (await b.Sync()).Review!;
        var plan = ConflictReview.Make(review, ReviewAction.KeepVersion, server[1].RevisionId);
        var error = await Assert.ThrowsAsync<ResolutionSizeException>(() => b.Sync(plan));
        Assert.Contains("size", error.Message);
        b.Restart();
        Assert.Equal(2, b.Journal.AllHeads().Count);
        Assert.Equal(0, b.Reservations);
        Assert.Equal(0, b.Journal.PendingCount);
    }

    [Theory]
    [InlineData("reference")]
    [InlineData("update")]
    [InlineData("remove")]
    [InlineData("delete")]
    [InlineData("add")]
    public async Task Sp572ViewerRepositoryRejectsMutation(string operation)
    {
        a.Note("remote");
        await a.Sync();
        await b.Sync(viewer: true);
        var row = Assert.Single(b.Notes.getAll());
        switch (operation)
        {
            case "reference":
                row.ContentBytes![0] = 0;
                row.Sync = null;
                b.Notes.GetItemById(row.Id)!.Content = "changed";
                b.Notes.Tracked().Single().Content = "changed";
                break;
            case "update":
                Assert.Throws<InvalidOperationException>(() => b.Notes.Update(new() { Id = row.Id, Content = "changed" }));
                break;
            case "remove": Assert.Throws<InvalidOperationException>(() => b.Notes.Remove(row.Id)); break;
            case "delete": Assert.Throws<InvalidOperationException>(b.Notes.DeleteDatabase); break;
            case "add":
                row.Id++;
                Assert.Throws<InvalidOperationException>(() => b.Notes.Add(row));
                break;
        }
        b.Notes.Save();
        b.Restart();
        Assert.Equal("remote", Assert.Single(b.Notes.getAll()).Content);
        await b.Sync(viewer: true);
        Assert.True(Assert.Single(b.Notes.getAll()).Sync!.ReadOnly);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Sp572LegacyViewerProtectsConflictingProjection(bool legacy)
    {
        a.Note("base");
        await a.Sync();
        await b.Sync();
        if (legacy) b.LegacyNote();
        b.Restart();
        if (legacy) Assert.Throws<InvalidOperationException>(() => b.Change("before pull"));
        var basis = server[0];
        server.Add(Incoming(basis.RecordId, [basis.RevisionId], "left"));
        server.Add(Incoming(basis.RecordId, [basis.RevisionId], "right"));
        await b.Sync(viewer: true);
        b.Restart();
        Assert.Equal(2, b.Journal.AllHeads().Count);
        var row = Assert.Single(b.Notes.getAll());
        Assert.True(row.Sync!.ReadOnly);
        Assert.Equal("base", row.Content);
        Assert.Throws<InvalidOperationException>(() => b.Change("changed"));
        Assert.Throws<InvalidOperationException>(() => b.Notes.RemoveAndSave(row.Id, row.Sync.Revision));
    }

    [Fact]
    public async Task Sp572PromotionDoesNotPublishLocalIntent()
    {
        b.Note("local");
        b.Denied = true;
        await Assert.ThrowsAsync<HttpRequestException>(() => b.Sync());
        var batch = b.Journal.PreparePush()!;
        b.Denied = false;
        await b.Sync(viewer: true);
        b.Note("private");
        b.Restart();
        await Assert.ThrowsAsync<JournalRecoveryException>(() => b.Sync());
        Assert.Empty(server);
        Assert.Empty(b.Pushes);
        Assert.Equal(1, b.Reservations);
        Assert.Equal(batch.Body, b.Journal.PreparePush()!.Body);
        Assert.Contains(b.Notes.getAll(), x => x.Content == "private");
    }

    [Theory]
    [InlineData(261600, true)]
    [InlineData(261770, false)]
    public async Task Sp572AdaptiveFieldJoinNeverDropsASelectedSource(int length, bool fits)
    {
        a.Note("start");
        await a.Sync();
        var basis = server[0];
        for (int i = 0; i < 9; i++)
            server.Add(Incoming(basis.RecordId, [basis.RevisionId], new string((char)('a' + i), length)));
        var review = (await b.Sync()).Review!;
        var origins = ConflictReview.Fields(review.Kind).Select((field, i) => (field, i))
            .ToDictionary(x => x.field, x => review.Heads[8 - x.i]);
        var plan = ConflictReview.Make(review, ReviewAction.MergeFields, selected: origins);
        if (!fits)
        {
            await Assert.ThrowsAsync<ResolutionSizeException>(() => b.Sync(plan));
            Assert.Equal(0, b.Reservations);
            Assert.Equal(9, b.Journal.AllHeads().Count);
            Assert.Equal(0, b.Journal.PendingCount);
            return;
        }
        await b.Sync(plan);
        Assert.All(origins.Values, id => Assert.Contains(id, server[10].ParentRevisions));
        Assert.Single(b.Journal.AllHeads());
        Assert.Equal(2, b.Reservations);
    }

    [Fact]
    public async Task Sp572StaleRepositoryCannotOverwriteViewerOrDeleteIt()
    {
        var stale = b.Notes;
        Assert.Empty(stale.getAll());
        b.Restart();
        a.Note("received");
        await a.Sync();
        await b.Sync(viewer: true);
        Assert.Throws<InvalidOperationException>(stale.Save);
        Assert.Throws<InvalidOperationException>(stale.DeleteDatabase);
        b.Restart();
        Assert.Equal("received", Assert.Single(b.Notes.getAll()).Content);
    }

    [Fact]
    public async Task Sp572ViewerCopiesAllCategoriesAndKeepsLocalChangesPrivate()
    {
        a.Passwords.AddAndSave(new() { Id = 1, Title = "synthetic", Login = "user", Password = "test" });
        a.Cards.AddAndSave(new() { Id = 1, Title = "test", CardNumber = "000000000000", BankName = "demo" });
        await a.Sync();
        b.Note("before");
        await b.Sync(viewer: true);
        var password = Assert.Single(b.Passwords.getAll());
        password.PasswordBytes![0] = 0;
        var card = Assert.Single(b.Cards.getAll());
        card.BankName = "changed";
        Assert.Throws<InvalidOperationException>(() => b.Cards.UpdateAndSave(card, card.Sync!.Revision));
        Assert.Throws<InvalidOperationException>(() => b.Passwords.RemoveAndSave(password.Id, password.Sync!.Revision));
        b.Cards.Save();
        b.Passwords.Save();
        b.Change("after");
        b.Restart();
        await Assert.ThrowsAsync<JournalRecoveryException>(() => b.Sync());
        Assert.Equal("test", Assert.Single(b.Passwords.getAll()).Password);
        Assert.Equal("demo", Assert.Single(b.Cards.getAll()).BankName);
        Assert.Equal("after", Assert.Single(b.Notes.getAll()).Content);
        Assert.Empty(b.Pushes);
        Assert.Equal(0, b.Reservations);
    }

    [Fact]
    public async Task Sp572ProtectedWriterRecoversEncryptedBatchAndAckButRejectsSnapshot()
    {
        var path = Path.Combine(root.FullName, "protected.sqlite");
        string? consent = null;
        var activation = new SyncActivation(path, () => Task.FromResult(consent),
            value => { consent = value; return Task.CompletedTask; });
        Task<SyncJournal> Open(bool enable = false) => activation.OpenAsync(a.Scope, "synthetic", enable,
            () => Task.FromResult("synthetic"), () => { }, default);

        a.Journal = await Open(true);
        File.Copy(path, path + ".empty");
        a.Note("synthetic");
        a.LosePush = true;
        await Assert.ThrowsAsync<TimeoutException>(() => a.Sync());
        var batch = Assert.Single(a.Pushes);
        a.Restart();
        a.Journal = await Open();
        Assert.Equal(batch.Body, a.Journal.PreparePush()!.Body);
        a.LoseAck = true;
        await Assert.ThrowsAsync<TimeoutException>(() => a.Sync());
        Assert.Equal(batch.BatchId, a.Pushes.Last().BatchId);
        var ack = Assert.Single(a.Acks);
        a.Restart();
        a.Journal = await Open();
        Assert.Equal(ack, a.Journal.ReadPendingAcknowledgement());
        await a.Sync();
        Assert.Equal(ack, a.Acks[1]);
        Assert.Single(server);
        Assert.Equal(1, a.Reservations);
        File.Move(path, path + ".latest");
        File.Copy(path + ".empty", path);
        a.Note("do not send");
        await Assert.ThrowsAsync<JournalRecoveryException>(() => a.Sync());
        await Assert.ThrowsAsync<JournalRecoveryException>(() => Open());
        Assert.Equal(1, a.Reservations);
        Assert.Equal(2, a.Pushes.Count);
        Assert.Equal(1, a.Vault.Dirty);
    }

    public void Dispose()
    {
        FileWorker.TestingFailPointHook = hook;
        CryptographicOperations.ZeroMemory(key);
        root.Delete(true);
    }
}
