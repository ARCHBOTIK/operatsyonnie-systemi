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
    private readonly Action<SyncRevision> authenticate;
    private readonly SemaphoreSlim gate = new(1, 1);

    public SyncExchange(SyncJournal journal, ISyncChannel channel, Action<SyncRevision> authenticate)
    {
        ArgumentNullException.ThrowIfNull(journal);
        ArgumentNullException.ThrowIfNull(channel);
        ArgumentNullException.ThrowIfNull(authenticate);
        (this.journal, this.channel, this.authenticate) = (journal, channel, authenticate);
        RequireMatchingScope();
    }

    /// <summary>Processes at most one push and one fresh page. Keeps pending data on failure.</summary>
    public async Task<SyncRound> RunAsync(CancellationToken ct = default)
    {
        await gate.WaitAsync(ct);
        try
        {
            RequireMatchingScope();
            if (journal.ReadPendingAcknowledgement() is { } saved)
                await CompleteAcknowledgementAsync(saved, ct);

            int sent = 0;
            var batch = journal.PreparePush();
            if (batch is not null)
            {
                var receipt = await channel.SendAsync(batch, ct);
                if (!journal.ConfirmPush(receipt)) throw new InvalidDataException("The push receipt does not match the journal.");
                sent = batch.Operations.Length;
            }

            var page = await channel.ReadAsync(ct);
            if (page.HasMore && page.Changes is { Length: 0 })
                throw new InvalidDataException("The server returned a page without progress.");
            ct.ThrowIfCancellationRequested();
            var pending = journal.CommitPull(page, authenticate);
            var outcome = await CompleteAcknowledgementAsync(pending, ct);
            return new(sent, page.Changes.Length,
                page.HasMore || journal.PendingCount > 0 || outcome == AcknowledgementResult.CursorExpired);
        }
        finally { gate.Release(); }
    }

    private async Task<AcknowledgementResult> CompleteAcknowledgementAsync(PendingSyncAcknowledgement pending, CancellationToken ct)
    {
        var outcome = await channel.AcknowledgeAsync(pending, ct);
        if (outcome is not (AcknowledgementResult.Committed or AcknowledgementResult.CursorExpired) ||
            !journal.FinishAcknowledgement(pending))
            throw new InvalidDataException("The acknowledgement does not match the journal.");
        return outcome;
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
