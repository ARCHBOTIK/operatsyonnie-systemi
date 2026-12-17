using System.Net;
using SecurePassword.SyncStorage;
using Xunit;

namespace SecurePassword.Tests;

public sealed class SyncExchangeTests : IDisposable
{
    private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory("sp-sync-exchange-");
    private readonly SyncScope scope = new(new Uri("https://sync.example"), Guid.NewGuid(), Guid.NewGuid());

    [Fact]
    public void TheChannelMustMatchTheEntireDurableScope()
    {
        var journal = Open();
        foreach (var other in new[] { scope with { Vault = Guid.NewGuid() }, scope with { Device = Guid.NewGuid() },
            scope with { Origin = new Uri("https://other.example") } })
            Assert.Throws<InvalidOperationException>(() => new SyncExchange(journal, new Channel(other), _ => { }));
    }

    [Fact]
    public async Task ExpiryDoesNotAdvanceAppliedPagesWhenTheFreshPullFails()
    {
        var journal = Open();
        var record = NewRevision();
        journal.CommitPull(new(1, [record], "expired", false), _ => { });
        var channel = new Channel(scope) { Acknowledge = _ => AcknowledgementResult.CursorExpired };
        // The channel has no replacement page. Simulate interruption after the 410.
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            new SyncExchange(Open(), channel, _ => { }).RunAsync());
        Assert.Equal(new[] { "ack:expired", "read" }, channel.Calls);
        Assert.Null(Open().ReadPendingAcknowledgement());
        Assert.Equal(record.RevisionId, Assert.Single(Open().ReadHeads(record.RecordId)).RevisionId);
        Assert.Equal(0, Open().AppliedPages);
    }

    [Fact]
    public async Task ExpiredPendingCursorReplaysThePageWithoutDuplicatingItsRevision()
    {
        var journal = Open();
        var record = NewRevision();
        var old = journal.CommitPull(new(1, [record], "expired", false), _ => { });
        var channel = new Channel(scope) { Page = new(1, [record], "renewed", false) };
        channel.Acknowledge = pending => pending == old ? AcknowledgementResult.CursorExpired : AcknowledgementResult.Committed;
        var verified = new List<Guid>();

        var result = await new SyncExchange(Open(), channel, value => verified.Add(value.RevisionId)).RunAsync();

        Assert.Equal(new SyncRound(0, 1, false), result);
        Assert.Equal(new[] { "ack:expired", "read", "ack:renewed" }, channel.Calls);
        Assert.Equal(record.RevisionId, Assert.Single(verified));
        Assert.Equal(record.RevisionId, Assert.Single(Open().ReadHeads(record.RecordId)).RevisionId);
        Assert.Null(Open().ReadPendingAcknowledgement());
        Assert.Equal(1, Open().AppliedPages);
    }

    [Fact]
    public async Task RevocationLeavesPreparedRequestAndNeverReportsACompletedRound()
    {
        var journal = Open();
        journal.CommitLocal(NewRevision());
        var prepared = Assert.IsType<PendingSyncBatch>(journal.PreparePush());
        var channel = new Channel(scope) { RejectSend = true };
        var error = await Assert.ThrowsAsync<HttpRequestException>(() =>
            new SyncExchange(journal, channel, _ => { }).RunAsync());

        Assert.Equal(HttpStatusCode.Unauthorized, error.StatusCode);
        Assert.Equal(new[] { "send" }, channel.Calls);
        var after = Assert.IsType<PendingSyncBatch>(Open().PreparePush());
        Assert.Equal(prepared.BatchId, after.BatchId);
        Assert.Equal(prepared.Body, after.Body);
        Assert.Equal(1, journal.PendingCount);
    }

    private SyncJournal Open() => new(Path.Combine(directory.FullName, "exchange.sqlite"), scope.Origin, scope.Vault, scope.Device);

    [Fact]
    public async Task MoreThanOnePushBatchKeepsTheWorkerRunningEvenWhenThePullIsEmpty()
    {
        var journal = Open();
        for (int i = 0; i < 101; i++) journal.CommitLocal(NewRevision());
        var channel = new Channel(scope) { Page = new(1, [], "page", false) };
        var exchange = new SyncExchange(journal, channel, _ => { });

        Assert.Equal(new SyncRound(100, 0, true), await exchange.RunAsync());
        Assert.Equal(1, Open().PendingCount);
        Assert.Equal(new SyncRound(1, 0, false), await exchange.RunAsync());
        Assert.Equal(0, Open().PendingCount);
    }

    private static SyncRevision NewRevision() => new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), [], 1, "YQ");
    public void Dispose() => directory.Delete(recursive: true);

    private sealed class Channel(SyncScope scope) : ISyncChannel
    {
        public SyncScope Scope => scope;
        internal List<string> Calls { get; } = [];
        internal SyncPullPage? Page { get; init; }
        internal bool RejectSend { get; init; }
        internal Func<PendingSyncAcknowledgement, AcknowledgementResult> Acknowledge { get; set; } = _ => AcknowledgementResult.Committed;

        public Task<SyncPushReceipt> SendAsync(PendingSyncBatch batch, CancellationToken ct)
        {
            Calls.Add("send");
            if (RejectSend) throw new HttpRequestException("synthetic revoked scope", null, HttpStatusCode.Unauthorized);
            return Task.FromResult(new SyncPushReceipt(batch.BatchId, batch.Operations));
        }

        public Task<SyncPullPage> ReadAsync(CancellationToken ct)
        {
            Calls.Add("read");
            return Task.FromResult(Page ?? throw new InvalidOperationException("No expected test page."));
        }

        public Task<AcknowledgementResult> AcknowledgeAsync(PendingSyncAcknowledgement pending, CancellationToken ct)
        {
            Calls.Add("ack:" + pending.Cursor);
            return Task.FromResult(Acknowledge(pending));
        }
    }
}
