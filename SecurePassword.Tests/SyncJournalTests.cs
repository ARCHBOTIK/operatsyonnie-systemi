using SecurePassword.SyncStorage;
using Xunit;

namespace SecurePassword.Tests;

public sealed class SyncJournalTests : IDisposable
{
    private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory("sp-sync-journal-");
    private readonly Uri origin = new("https://sync.example");
    private readonly Guid vault = Guid.NewGuid();
    private readonly Guid device = Guid.NewGuid();

    [Fact]
    public void RestartAndNewEditsPreserveThePreparedWireBatchUntilAnExactReceipt()
    {
        var journal = Open();
        var first = NewRevision(Guid.NewGuid());
        journal.CommitLocal(first);
        var batch = Assert.IsType<PendingSyncBatch>(journal.PreparePush());

        var reopened = Open();
        var second = NewRevision(first.RecordId, [first.RevisionId]);
        reopened.CommitLocal(second);
        var repeat = Assert.IsType<PendingSyncBatch>(reopened.PreparePush());
        Assert.Equal(batch.BatchId, repeat.BatchId);
        Assert.Equal(batch.Body, repeat.Body);
        Assert.Equal(batch.Operations, repeat.Operations);
        Assert.False(reopened.ConfirmPush(new(batch.BatchId, [second.OperationId])));
        Assert.Equal(2, reopened.PendingCount);

        Assert.True(reopened.ConfirmPush(new(batch.BatchId, [first.OperationId])));
        var next = Assert.IsType<PendingSyncBatch>(journal.PreparePush());
        Assert.Equal(new[] { second.OperationId }, next.Operations);
        Assert.NotEqual(batch.BatchId, next.BatchId);
        Assert.False(journal.ConfirmPush(new(batch.BatchId, [first.OperationId])));
        Assert.Equal(1, journal.PendingCount);
    }

    [Fact]
    public void FailedAuthenticationRollsBackEarlierRevisionsAndLeavesNoAcknowledgement()
    {
        var journal = Open();
        var first = NewRevision(Guid.NewGuid());
        var second = NewRevision(first.RecordId, [first.RevisionId]);
        var page = new SyncPullPage(1, [first, second], "cursor-a", false);

        Assert.Throws<InvalidDataException>(() => journal.CommitPull(page, revision =>
        {
            if (revision.RevisionId == second.RevisionId)
                throw new InvalidDataException("Synthetic authentication rejection.");
        }));
        var reopened = Open();
        Assert.Empty(reopened.ReadHeads(first.RecordId));
        Assert.Null(reopened.ReadPendingAcknowledgement());

        var pending = reopened.CommitPull(page, _ => { });
        Assert.Equal(pending, Open().ReadPendingAcknowledgement());
        Assert.Equal(second.RevisionId, Assert.Single(Open().ReadHeads(first.RecordId)).RevisionId);
        Assert.False(reopened.FinishAcknowledgement(new(pending.Cursor, Guid.NewGuid())));
        Assert.True(Open().FinishAcknowledgement(pending));
        Assert.Null(reopened.ReadPendingAcknowledgement());
    }

    [Fact]
    public void WrongScopeAndAlteredReplaysAreRejectedWithoutChangingTheJournal()
    {
        var journal = Open();
        var revision = NewRevision(Guid.NewGuid());
        var accepted = journal.CommitPull(new(1, [revision], "old-cursor", false), _ => { });
        Assert.True(journal.FinishAcknowledgement(accepted));
        Assert.Throws<InvalidDataException>(() =>
            new SyncJournal(DatabasePath, new Uri("https://other.example"), vault, device));
        Assert.Throws<InvalidDataException>(() =>
            new SyncJournal(DatabasePath, origin, vault, Guid.NewGuid()));
        var changed = revision with { Envelope = "Yg" };
        Assert.Throws<InvalidDataException>(() =>
            journal.CommitPull(new(1, [changed], "new-cursor", false), _ => { }));

        Assert.Equal(revision.Envelope, Assert.Single(Open().ReadHeads(revision.RecordId)).Envelope);
        Assert.Null(Open().ReadPendingAcknowledgement());
    }

    [Fact]
    public void ReplacingTheFileCannotSendAQueueFromAnotherOrigin()
    {
        var journal = Open();
        var otherPath = Path.Combine(directory.FullName, "other.sqlite");
        var other = new SyncJournal(otherPath, new Uri("https://other.example"), vault, device);
        other.CommitLocal(NewRevision(Guid.NewGuid()));
        other.PreparePush();
        File.Move(otherPath, DatabasePath, overwrite: true);
        Assert.Throws<InvalidDataException>(() => journal.PreparePush());
    }

    private string DatabasePath => Path.Combine(directory.FullName, "sync.sqlite");

    [Theory]
    [InlineData("YR")]
    [InlineData("YQ==")]
    [InlineData("YQ\n")]
    [InlineData("A")]
    public void NonCanonicalEnvelopesCannotEnterTheDurableOutbox(string envelope)
    {
        var journal = Open();
        Assert.Throws<InvalidDataException>(() => journal.CommitLocal(NewRevision(Guid.NewGuid()) with { Envelope = envelope }));
        Assert.Equal(0, Open().PendingCount);
        Assert.Null(journal.PreparePush());
    }

    private SyncJournal Open() => new(DatabasePath, origin, vault, device);
    private static SyncRevision NewRevision(Guid record, Guid[]? parents = null) =>
        new(Guid.NewGuid(), record, Guid.NewGuid(), parents ?? [], 1, "YQ");

    public void Dispose() => directory.Delete(recursive: true);
}
