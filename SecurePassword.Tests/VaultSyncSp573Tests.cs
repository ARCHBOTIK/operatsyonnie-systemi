using System.Net;
using System.Text.Json;
using SecurePassword.SyncStorage;
using SecurePassword.Views.History;
using SecurePassword.Views.Sync;
using Xunit;

namespace SecurePassword.Tests;

public sealed partial class VaultSyncTests
{
    private string Database => Path.Combine(root.FullName, "protected.sqlite");
    private string? consent;

    private async Task Reopen(bool enable = false)
    {
        b.Restart();
        var activation = new SyncActivation(Database, () => Task.FromResult(consent),
            value => { consent = value; return Task.CompletedTask; });
        b.Journal = await activation.OpenAsync(b.Scope, "synthetic", enable,
            () => Task.FromResult("synthetic"), () => { }, default);
    }

    private async Task<VaultSyncResult> Receive(Action guard, ISyncChannel? channel = null, bool viewer = true)
    {
        using var active = new ActiveSyncEpoch(key, 1, () => 1, 1);
        return await new VaultSync(b.Journal, channel ?? b, b.Vault, active,
            viewer ? null : _ => throw new InvalidOperationException(), guard).RunAsync(default);
    }

    private void RestoreOld()
    {
        File.Move(Database, Database + ".current");
        File.Copy(Database + ".old", Database);
    }

    private async Task RestoreCurrent()
    {
        var held = consent;
        await Assert.ThrowsAsync<JournalRecoveryException>(() => Reopen());
        Assert.Equal(held, consent);
        Assert.Equal(File.ReadAllBytes(Database + ".old"), File.ReadAllBytes(Database));
        File.Move(Database + ".current", Database, true);
        await Reopen();
    }

    [Theory]
    [InlineData("before-read", AtomicWriteStage.TempCreated)]
    [InlineData("passwords.dat", AtomicWriteStage.BeforeCommit)]
    [InlineData("cards.dat", AtomicWriteStage.AfterFlush)]
    [InlineData("notes.dat", AtomicWriteStage.BeforeCommit)]
    [InlineData("notes.dat", AtomicWriteStage.DuringWrite)]
    public async Task Sp573RollbackCannotPublishAnyCategory(string target, AtomicWriteStage cut)
    {
        await Reopen(true);
        a.Note("base");
        a.Passwords.AddAndSave(new() { Id = 1, Title = "test", Login = "user", Password = "base" });
        a.Cards.AddAndSave(new() { Id = 1, Title = "test", CardNumber = "000000000000", BankName = "base" });
        await a.Sync();
        await b.Sync(viewer: true);
        File.Copy(Database, Database + ".old");

        async Task Publish(string text)
        {
            a.Change(text);
            var p = Assert.Single(a.Passwords.getAll());
            p.Password = text;
            a.Passwords.UpdateAndSave(p, p.Sync!.Revision);
            var c = Assert.Single(a.Cards.getAll());
            c.BankName = text;
            a.Cards.UpdateAndSave(c, c.Sync!.Revision);
            await a.Sync();
        }
        void Check(string text)
        {
            Assert.Equal(text, Assert.Single(b.Notes.getAll()).Content);
            Assert.Equal(text, Assert.Single(b.Passwords.getAll()).Password);
            Assert.Equal(text, Assert.Single(b.Cards.getAll()).BankName);
        }
        await Publish("newer");
        await b.Sync(viewer: true);
        Check("newer");
        var previous = Directory.GetFiles(Path.Combine(root.FullName, "2"), "*.dat")
            .ToDictionary(path => path, File.ReadAllBytes);
        await Publish("latest");
        var before = consent;
        FileWorker.TestingFailPointHook = (path, stage) =>
        {
            if (Path.GetFileName(path) == target && stage == cut) RestoreOld();
        };
        await Assert.ThrowsAsync<JournalRecoveryException>(() => Receive(() =>
        {
            // The first guard after promotion of the pull, before reading heads.
            if (target == "before-read" && consent != before && consent!.StartsWith("active:") &&
                !File.Exists(Database + ".current")) RestoreOld();
        }));
        FileWorker.TestingFailPointHook = hook;
        Assert.Equal(2, b.Acks.Count);
        Assert.Equal(6, b.Cursor);
        foreach (var (file, bytes) in previous) Assert.Equal(bytes, File.ReadAllBytes(file));
        await RestoreCurrent();
        Check("newer");
        var pending = Assert.IsType<PendingSyncAcknowledgement>(b.Journal.ReadPendingAcknowledgement());
        await b.Sync(viewer: true);
        await Reopen();
        Check("latest");
        Assert.Equal(pending, b.Acks[2]);
        Assert.Null(b.Journal.ReadPendingAcknowledgement());
    }

    [Theory]
    [InlineData("cards.dat")]
    [InlineData("notes.dat")]
    public async Task Sp573InterruptedReplacementReplaysWholePage(string locked)
    {
        await Reopen(true);
        a.Note("previous");
        a.Passwords.AddAndSave(new() { Id = 1, Title = "test", Login = "user", Password = "previous" });
        a.Cards.AddAndSave(new() { Id = 1, Title = "test", CardNumber = "000000000000", BankName = "previous" });
        await a.Sync();
        await b.Sync(viewer: true);
        a.Note("new");
        a.Passwords.AddAndSave(new() { Id = 2, Title = "test", Login = "user", Password = "new" });
        a.Cards.AddAndSave(new() { Id = 2, Title = "test", CardNumber = "000000000000", BankName = "new" });
        await a.Sync();

        // On Windows a reader without delete sharing permits the file check
        // but prevents the actual second or third File.Replace.
        int changedPasswords = 0, changedCards = 0, changedNotes = 0;
        b.Passwords.Projected += () => throw new InvalidOperationException();
        b.Passwords.Projected += () => changedPasswords++;
        b.Cards.Projected += () => changedCards++;
        b.Notes.Projected += () => changedNotes++;
        using (File.OpenRead(Path.Combine(root.FullName, "2", locked)))
            await Assert.ThrowsAnyAsync<IOException>(() => b.Sync(viewer: true));
        Assert.Single(b.Acks);
        Assert.Equal(1, changedPasswords);
        Assert.Equal(locked == "cards.dat" ? 0 : 1, changedCards);
        Assert.Equal(0, changedNotes);
        await Reopen();
        var saved = Assert.IsType<PendingSyncAcknowledgement>(b.Journal.ReadPendingAcknowledgement());
        Assert.Equal(2, b.Passwords.getAll().Count());
        Assert.Equal(locked == "cards.dat" ? 1 : 2, b.Cards.getAll().Count());
        Assert.Equal("previous", Assert.Single(b.Notes.getAll()).Content);
        await b.Sync(viewer: true);
        await Reopen();
        Assert.Equal(saved, b.Acks[1]);
        Assert.Null(b.Journal.ReadPendingAcknowledgement());
        Assert.Equal(["new", "previous"], b.Passwords.getAll().Select(x => x.Password).Order());
        Assert.Equal(["new", "previous"], b.Cards.getAll().Select(x => x.BankName).Order());
        Assert.Equal(["new", "previous"], b.Notes.getAll().Select(x => x.Content).Order());
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task Sp573PullChecksEachDispatchAndRejectsLateResponse(bool inFlight, bool nextPage)
    {
        await Reopen(true);
        a.Note("base");
        await a.Sync();
        await b.Sync(viewer: true);
        File.Copy(Database, Database + ".old");
        a.Change("newer");
        await a.Sync();
        await b.Sync(viewer: true);
        var record = server[0].RecordId;
        for (int i = 1; i <= (nextPage ? 101 : 1); i++)
            server.Add(Incoming(record, [server[^1].RevisionId], $"change-{i}"));
        if (inFlight) b.Mutate = row => { RestoreOld(); return row; };
        int guards = 0;
        await Assert.ThrowsAsync<JournalRecoveryException>(() => Receive(() =>
        {
            if (!inFlight && (nextPage ? b.Acks.Count == 3 : ++guards == 2)) RestoreOld();
        }));
        b.Mutate = null;
        Assert.Equal(nextPage || inFlight ? 3 : 2, b.Reads);
        Assert.Equal(nextPage ? 3 : 2, b.Acks.Count);
        await RestoreCurrent();
        Assert.Equal(nextPage ? "change-100" : "newer", Assert.Single(b.Notes.getAll()).Content);
        Assert.Null(b.Journal.ReadPendingAcknowledgement());
        await b.Sync(viewer: true);
        Assert.Equal(server.Count, b.Cursor);
        Assert.Equal(nextPage ? "change-101" : "change-1", Assert.Single(b.Notes.getAll()).Content);
    }

    [Fact]
    public async Task Sp573ViewerReplaysBothDisplayedVersionsAndContinues()
    {
        await Reopen(true);
        a.Note("base");
        await a.Sync();
        await b.Sync();
        b.Change(new string('z', 262144));
        a.Change("remote");
        await a.Sync();
        await b.Sync();
        var local = b.Notes.getAll().Single(x => x.Sync!.Dirty);
        b.Notes.UpdateAndSave(new() { Id = local.Id, Content = "short" }, local.Sync!.Revision);
        await b.Sync();
        var record = local.Sync.Record;
        var versions = b.Notes.getAll().ToDictionary(x => x.Id, x => (x.Content, x.Sync!.Revision));
        Assert.Equal(2, versions.Count);
        var sent = (b.Pushes.Count, b.Reservations);
        b.Note("private");
        a.Note("other");
        await a.Sync();
        await Reopen();
        b.LoseAck = true;
        await Assert.ThrowsAsync<TimeoutException>(() => b.Sync(viewer: true));
        await Reopen();
        var pending = Assert.IsType<PendingSyncAcknowledgement>(b.Journal.ReadPendingAcknowledgement());
        a.Note("next");
        await a.Sync();
        var result = await b.Sync(viewer: true);
        Assert.Equal(2, result.Review!.Heads.Count);
        Assert.Equal(pending, b.Acks[^2]);
        await Reopen();
        Assert.Equal(server.Count, b.Cursor);
        Assert.Null(b.Journal.ReadPendingAcknowledgement());
        Assert.Equal(2, b.Journal.ReadHeads(record).Count);
        var rows = b.Notes.getAll().ToArray();
        Assert.Equal(["next", "other", "private", "remote", "short"], rows.Select(x => x.Content).Order());
        foreach (var row in rows.Where(x => x.Sync!.Record == record))
        {
            Assert.Equal(versions[row.Id], (row.Content, row.Sync!.Revision));
            Assert.True(row.Sync.ReadOnly);
            Assert.Throws<InvalidOperationException>(() => b.Notes.RemoveAndSave(row.Id, row.Sync.Revision));
            Assert.Throws<InvalidOperationException>(() => b.Notes.UpdateAndSave(row, row.Sync.Revision));
        }
        Assert.True(rows.Single(x => x.Content == "private").Sync!.Dirty);
        await Assert.ThrowsAsync<JournalRecoveryException>(() => b.Sync());
        Assert.Equal(sent, (b.Pushes.Count, b.Reservations));

        // A later explicit resolution on a writer collapses the display only.
        var review = (await a.Sync()).Review!;
        await a.Sync(ConflictReview.Make(review, ReviewAction.KeepVersion, review.Heads[0]));
        await b.Sync(viewer: true);
        await Reopen();
        Assert.True(Assert.Single(b.Notes.getAll(), x => x.Sync!.Record == record).Sync!.ReadOnly);
        Assert.Equal(sent, (b.Pushes.Count, b.Reservations));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Sp573ConflictProjectionRequiresItsOriginalCheckpoint(bool rollback)
    {
        await Reopen(true);
        a.Note("ancestor");
        await a.Sync();
        await b.Sync();
        File.Copy(Database, Database + ".old");
        var first = server[0];
        server.Add(Incoming(first.RecordId, [first.RevisionId], "left"));
        server.Add(Incoming(first.RecordId, [first.RevisionId], "right"));
        a.Note("other");
        await a.Sync();
        var path = Path.Combine(root.FullName, "2", "notes.dat");
        var original = File.ReadAllBytes(path);
        FileWorker.TestingFailPointHook = (file, stage) =>
        {
            if (file != path || stage != AtomicWriteStage.BeforeCommit) return;
            if (rollback) RestoreOld();
            else b.Journal.EnterRole(viewer: true); // valid newer point, same pending ACK
        };
        await Assert.ThrowsAsync<JournalRecoveryException>(() => b.Sync(viewer: rollback));
        FileWorker.TestingFailPointHook = hook;
        Assert.Equal(original, File.ReadAllBytes(path));
        Assert.Single(b.Acks);
        if (rollback) await RestoreCurrent();
        else await Reopen();
        var ack = Assert.IsType<PendingSyncAcknowledgement>(b.Journal.ReadPendingAcknowledgement());
        var review = (await b.Sync(viewer: true)).Review!;
        Assert.Equal(ack, b.Acks[1]);
        await Reopen();
        Assert.Equal(2, review.Heads.Count);
        Assert.Equal(["ancestor", "other"], b.Notes.getAll().Select(x => x.Content).Order());
        Assert.All(b.Notes.getAll(), x => Assert.True(x.Sync!.ReadOnly));
        Assert.Null(b.Journal.ReadPendingAcknowledgement());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Sp573RollbackDuringCredentialsStopsHttpDispatch(bool atAck)
    {
        await Reopen(true);
        File.Copy(Database, Database + ".old");
        a.Note("received");
        await a.Sync();
        await b.Sync(viewer: true);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new SyncPullPage(1, [], "page1", false), JsonSerializerOptions.Web);
        var handler = new PageHandler(bytes);
        using var http = new HttpSyncChannel(b.Scope, 1, "1.2.0", _ =>
        {
            if (!atAck || handler.Reads == 1) RestoreOld();
            return Task.FromResult("fixture");
        }, new HttpClient(handler));
        await Assert.ThrowsAsync<JournalRecoveryException>(() => Receive(() => { }, http));
        Assert.Equal(atAck ? 1 : 0, handler.Reads);
        Assert.Equal(0, handler.Acks);
        await RestoreCurrent();
        Assert.Equal(atAck, b.Journal.ReadPendingAcknowledgement() is not null);
        Assert.Equal("received", Assert.Single(b.Notes.getAll()).Content);
        await b.Sync(viewer: true);
        Assert.Null(b.Journal.ReadPendingAcknowledgement());
    }

    private sealed class PageHandler(byte[] bytes) : HttpMessageHandler
    {
        internal int Acks, Reads;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.Method == HttpMethod.Post)
            {
                Assert.EndsWith("/acknowledgements", request.RequestUri!.AbsolutePath);
                Acks++;
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent));
            }
            Assert.Equal(HttpMethod.Get, request.Method);
            var content = new ByteArrayContent(Reads++ == 0 ? bytes :
                JsonSerializer.SerializeToUtf8Bytes(new SyncPullPage(1, [], "empty", false), JsonSerializerOptions.Web));
            content.Headers.ContentType = new("application/json");
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content });
        }
    }

    [Theory]
    [InlineData(false, false, -1)]
    [InlineData(true, false, -1)]
    [InlineData(false, false, 0)]
    [InlineData(true, true, 0)]
    [InlineData(false, true, 1)]
    [InlineData(true, false, 1)]
    public async Task Sp573ExactWireLimitAndReplay(bool viewer, bool more, int delta)
    {
        await Reopen(true);
        // Same encrypted notes and 32-character cursor as the Node fixture.
        var stamp = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        for (int i = 1; i <= 12; i++)
        {
            int length = i == 12 ? 260496 + delta + 1 + (more && delta == 0 ? 1 : 0) : 261840;
            if (more && delta == 1 && i == 1) length++;
            a.Notes.AddAndSave(new() { Id = i, Content = new string('x', length), CreatedAt = stamp, UpdatedAt = stamp });
            if (i % 6 == 0) await a.Sync();
        }
        var page = new SyncPullPage(1, server.ToArray(), new string('a', 32), more);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(page, JsonSerializerOptions.Web);
        Assert.Equal(4194304 + delta, bytes.Length);
        for (int attempt = 0; attempt < 2; attempt++)
        {
            var handler = new PageHandler(bytes);
            using var http = new HttpSyncChannel(b.Scope, 1, "1.2.0", _ => Task.FromResult("fixture"), new HttpClient(handler));
            if (delta > 0)
            {
                await Assert.ThrowsAsync<InvalidDataException>(() => Receive(() => { }, http, viewer));
                Assert.Throws<InvalidDataException>(() => b.Journal.CommitPull(page, _ => { }));
            }
            else await Receive(() => { }, http, viewer);
            await Reopen();
            Assert.Equal(delta > 0 ? 0 : more ? 2 : 1, handler.Acks);
            Assert.Equal(delta > 0 ? 0 : 12, b.Journal.AllHeads().Count);
            Assert.Equal(delta > 0 ? 0 : 12, b.Notes.getAll().Count());
            Assert.Null(b.Journal.ReadPendingAcknowledgement());
            Assert.Equal((attempt + 1) * handler.Acks, b.Journal.AppliedPages);
        }
    }
}
