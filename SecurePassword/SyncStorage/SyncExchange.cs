namespace SecurePassword.SyncStorage;

public enum AcknowledgementResult { Committed, CursorExpired }

public interface ISyncChannel
{
    SyncScope Scope { get; }
    Task<SyncPushReceipt> SendAsync(PendingSyncBatch batch, CancellationToken ct);
    Task<SyncPullPage> ReadAsync(CancellationToken ct);
    Task<AcknowledgementResult> AcknowledgeAsync(PendingSyncAcknowledgement pending, CancellationToken ct);
}

public sealed record SyncRound(int Sent, int Read, bool HasMore);

/// <summary>Exchanges encrypted journal records through an already authenticated device channel.</summary>
public sealed class SyncExchange
{
    private readonly SyncJournal journal;
    private readonly ISyncChannel channel;
    private readonly Action<SyncRevision, Func<Guid, SyncRevision?>> authenticate;
    private readonly Func<string?, CancellationToken, Task>? project;
    internal Func<PendingSyncAcknowledgement, CancellationToken, string?>? ProjectSnapshot { get; init; }
    private readonly SemaphoreSlim gate = new(1, 1);

    public SyncExchange(SyncJournal journal, ISyncChannel channel, Action<SyncRevision> authenticate,
        Func<CancellationToken, Task>? project = null)
        : this(journal, channel, (revision, _) => authenticate(revision),
            project is null ? null : (_, ct) => project(ct))
    {
        ArgumentNullException.ThrowIfNull(authenticate);
    }

    internal SyncExchange(SyncJournal journal, ISyncChannel channel,
        Action<SyncRevision, Func<Guid, SyncRevision?>> authenticate, Func<string?, CancellationToken, Task>? project)
    {
        ArgumentNullException.ThrowIfNull(journal);
        ArgumentNullException.ThrowIfNull(channel);
        ArgumentNullException.ThrowIfNull(authenticate);
        this.project = project;
        (this.journal, this.channel, this.authenticate) = (journal, channel, authenticate);
        RequireMatchingScope();
    }

    /// <summary>Processes at most one push and one fresh page. Keeps pending data on failure.</summary>
    public Task<SyncRound> RunAsync(CancellationToken ct = default) => RunAsync(ct, true);

    internal async Task<SyncRound> RunAsync(CancellationToken ct, bool canWrite)
    {
        await gate.WaitAsync(ct);
        try
        {
            RequireMatchingScope();
            if (journal.ReadPendingAcknowledgement() is { } saved)
                await CompleteAcknowledgementAsync(saved, ct);

            int sent = canWrite ? await SendBatchAsync(ct) : 0;

            // A new pull needs its own admission, even after replaying an ACK.
            // A response already in flight is checked inside CommitPull.
            ct.ThrowIfCancellationRequested();
            var point = journal.FreshPoint();
            var page = channel is HttpSyncChannel http
                ? await http.ReadAsync(ct, () => RequireSamePoint(point))
                : await channel.ReadAsync(ct);
            if (page.HasMore && page.Changes is { Length: 0 })
                throw new InvalidDataException("The server returned a page without progress.");
            ct.ThrowIfCancellationRequested();
            var pending = journal.CommitPull(page, authenticate, point);
            var outcome = await CompleteAcknowledgementAsync(pending, ct);
            return new(sent, page.Changes.Length,
                page.HasMore || canWrite && journal.PendingCount > 0 || outcome == AcknowledgementResult.CursorExpired);
        }
        finally { gate.Release(); }
    }

    // Bound the outbox while catching up with large offline edits. A saved
    // batch can be delivered even when there is no new nonce reservation.
    internal async Task<int> FlushAsync(CancellationToken ct)
    {
        await gate.WaitAsync(ct);
        try
        {
            RequireMatchingScope();
            return await SendBatchAsync(ct);
        }
        finally { gate.Release(); }
    }

    private async Task<int> SendBatchAsync(CancellationToken ct)
    {
        var batch = journal.PreparePush();
        if (batch is null) return 0;
        ct.ThrowIfCancellationRequested();
        journal.EnterRole(viewer: false);
        var receipt = await channel.SendAsync(batch, ct);
        ct.ThrowIfCancellationRequested();
        if (!journal.ConfirmPush(receipt)) throw new InvalidDataException("The push receipt does not match the journal.");
        return batch.Operations.Length;
    }

    private async Task<AcknowledgementResult> CompleteAcknowledgementAsync(PendingSyncAcknowledgement pending, CancellationToken ct)
    {
        // A crash between journal commit and vault replacement leaves this same
        // pending ACK. Always redo idempotent projection before sending it.
        var point = ProjectSnapshot is null ? journal.AcknowledgementPoint(pending) : ProjectSnapshot(pending, ct);
        if (project is not null) await project(point, ct);
        ct.ThrowIfCancellationRequested();
        RequireSamePoint(point);
        var outcome = channel is HttpSyncChannel http
            ? await http.AcknowledgeAsync(pending, ct, () => RequireSamePoint(point))
            : await channel.AcknowledgeAsync(pending, ct);
        ct.ThrowIfCancellationRequested();
        if (outcome is not (AcknowledgementResult.Committed or AcknowledgementResult.CursorExpired) ||
            !journal.FinishAcknowledgement(pending, outcome, point))
            throw new InvalidDataException("The acknowledgement does not match the journal.");
        return outcome;
    }

    private void RequireSamePoint(string? expected)
    {
        if (journal.FreshPoint() != expected) throw new JournalRecoveryException();
    }

    private void RequireMatchingScope()
    {
        var expected = journal.Scope;
        var actual = channel.Scope;
        if (actual is null || actual.Vault != expected.Vault || actual.Device != expected.Device ||
            actual.Origin?.IsAbsoluteUri != true ||
            !string.Equals(actual.Origin.AbsoluteUri, expected.Origin.AbsoluteUri, StringComparison.Ordinal))
            throw new InvalidOperationException("The authenticated channel does not match this journal.");
    }
}
