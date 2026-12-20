using SecurePassword.SyncStorage;
using SecurePassword.Views.Sync;
using Xunit;

namespace SecurePassword.Tests;

public sealed class SyncActivationTests : IDisposable
{
    private readonly DirectoryInfo root = Directory.CreateTempSubdirectory("synthetic-activation-");
    private readonly SyncScope scope = new(new("https://sync.example"), Guid.NewGuid(), Guid.NewGuid());
    private const string Binding = "device/profile/epoch-key/dek";
    private string? consent;
    private string PathName => Path.Combine(root.FullName, "journal.sqlite");
    private int network;

    private async Task<SyncJournal> Start(bool enable, string binding = Binding, Action? check = null,
        Func<string, Task>? write = null, SyncScope? other = null)
    {
        var activation = new SyncActivation(PathName, () => Task.FromResult(consent),
            write ?? (value => { consent = value; return Task.CompletedTask; }));
        var journal = await activation.OpenAsync(other ?? scope, binding, enable,
            () => Task.FromResult(binding), check ?? (() => { }), default);
        Assert.StartsWith("active:", consent);
        network++;
        return journal;
    }

    [Fact]
    public async Task RemediationActivationResumesAcrossEveryGuardBoundary()
    {
        // Cover both sides of protected writes, SQLite initialization and
        // publication, including rollback before the initial SQLite commit.
        int checks = 0;
        await Start(true, check: () => checks++);
        Assert.True(checks >= 10);
        for (int cut = 1; cut <= checks; cut++)
        {
            using var fixture = new SyncActivationTests();
            int current = 0;
            await Assert.ThrowsAsync<OperationCanceledException>(() => fixture.Start(true, check: () =>
            {
                if (++current == cut) throw new OperationCanceledException();
            }));
            Assert.Equal(0, fixture.network);
            var id = fixture.consent?.Split(':')[1];
            await fixture.Start(!File.Exists(fixture.PathName));
            if (id is not null) Assert.Equal(id, fixture.consent!.Split(':')[1]);
            var active = fixture.consent;
            await fixture.Start(false);
            Assert.Equal(active, fixture.consent);
        }
    }

    [Fact]
    public async Task RemediationNoAutomaticConsentOrRecreationOfLostOrReplacedJournal()
    {
        await Assert.ThrowsAsync<JournalRecoveryException>(() => Start(false));
        Assert.Null(consent);
        var open = await Start(true);
        var saved = consent;
        File.Move(PathName, PathName + ".saved");
        await Assert.ThrowsAsync<JournalRecoveryException>(() => Start(true));
        Assert.False(File.Exists(PathName));
        using var substitute = new SyncActivationTests();
        await substitute.Start(true, other: scope);
        File.Copy(substitute.PathName, PathName);
        await Assert.ThrowsAsync<JournalRecoveryException>(() => Start(false));
        Assert.Throws<InvalidDataException>(() => open.AllHeads());
        Assert.Equal(saved, consent);
        Assert.Equal(1, network);
    }

    [Theory]
    [InlineData("device/profile/epoch-key/new-dek")]
    [InlineData("device/new-profile/epoch-key/dek")]
    [InlineData("device/profile/new-key/dek")]
    public async Task RemediationInterruptedActivationRequiresOriginalBinding(string different)
    {
        await Assert.ThrowsAsync<IOException>(() => Start(true, write: value =>
        {
            consent = value;
            throw new IOException();
        }));
        var saved = consent;
        await Assert.ThrowsAsync<EpochChangedException>(() => Start(true, different));
        Assert.Equal(saved, consent);
        Assert.False(File.Exists(PathName));
        Assert.Equal(0, network);
        await Start(true);
        await Assert.ThrowsAsync<EpochChangedException>(() => Start(false, different));
        Assert.Equal(1, network);
    }

    [Fact]
    public async Task RemediationSessionChangeWhileSavingConsentPreventsDispatch()
    {
        var session = new VaultSessionService();
        session.MarkAuthenticated();
        var generation = session.Generation;
        await Assert.ThrowsAsync<OperationCanceledException>(() => Start(true, check: () =>
        {
            if (session.Generation != generation) throw new OperationCanceledException();
        }, write: value =>
        {
            consent = value;
            session.MarkAuthenticated();
            return Task.CompletedTask;
        }));
        Assert.StartsWith("preparing:", consent);
        session.Dispose();
        Assert.False(File.Exists(PathName));
        Assert.Equal(0, network);
        await Start(true);
        Assert.Equal(1, network);
    }

    [Fact]
    public async Task RemediationLegacyConsentRequiresExistingScopedDatabase()
    {
        consent = Binding;
        await Assert.ThrowsAsync<JournalRecoveryException>(() => Start(true));
        Assert.Equal(Binding, consent);
        var old = new SyncJournal(PathName, scope.Origin, scope.Vault, scope.Device);
        var pending = old.CommitPull(new(1, [], "page", false), _ => throw new InvalidOperationException());
        Assert.Equal(pending, (await Start(false)).ReadPendingAcknowledgement());
        await Assert.ThrowsAsync<JournalRecoveryException>(() => Start(false, other: scope with { Vault = Guid.NewGuid() }));
        Assert.Equal(1, network);
    }

    [Theory]
    [InlineData("prepare")]
    [InlineData("receipt")]
    [InlineData("pending")]
    [InlineData("finish")]
    public async Task Sp572SameInstanceRollbackStopsAdmission(string stage)
    {
        var journal = await Start(true);
        var snapshot = PathName + ".old";
        if (stage is "pending" or "finish")
        {
            if (stage == "pending") File.Copy(PathName, snapshot);
            var ack = journal.CommitPull(new(1, [], "page", false), _ => { });
            if (stage == "finish")
            {
                File.Copy(PathName, snapshot);
                Assert.True(journal.FinishAcknowledgement(ack));
            }
        }
        else
        {
            if (stage == "prepare") File.Copy(PathName, snapshot);
            journal.CommitLocal(new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), [], 1, "AQ"));
            var batch = journal.PreparePush()!;
            if (stage == "receipt")
            {
                File.Copy(PathName, snapshot);
                Assert.True(journal.ConfirmPush(new(batch.BatchId, batch.Operations)));
            }
        }
        var protectedState = consent;
        File.Move(PathName, PathName + ".current");
        File.Copy(snapshot, PathName);
        await Assert.ThrowsAsync<JournalRecoveryException>(() => Start(false));
        Assert.Equal(protectedState, consent);
        Assert.Equal(1, network);
        Assert.Equal(File.ReadAllBytes(snapshot), File.ReadAllBytes(PathName));
    }

    [Theory]
    [InlineData("before-intent")]
    [InlineData("after-intent")]
    [InlineData("after-commit")]
    [InlineData("after-active")]
    public async Task Sp572CheckpointInterruption(string cut)
    {
        bool enabled = false;
        var journal = await Start(true, write: next =>
        {
            bool intent = next.StartsWith("intent:", StringComparison.Ordinal);
            if (enabled && cut == (intent ? "before-intent" : "after-commit")) throw new IOException();
            consent = next;
            if (enabled && cut == (intent ? "after-intent" : "after-active")) throw new IOException();
            return Task.CompletedTask;
        });
        enabled = true;
        Assert.Throws<IOException>(() => journal.CommitPull(new(1, [], "page", false), _ => { }));
        if (cut == "after-intent")
        {
            var held = consent;
            Assert.StartsWith("intent:", held);
            await Assert.ThrowsAsync<JournalRecoveryException>(() => Start(true));
            Assert.Equal(held, consent);
            Assert.Null(journal.ReadPendingAcknowledgement());
            return;
        }
        var pending = journal.ReadPendingAcknowledgement();
        var reopened = await Start(false);
        if (cut == "before-intent") Assert.Null(pending);
        else Assert.Equal("page", pending!.Cursor);
        Assert.Equal(pending, reopened.ReadPendingAcknowledgement());
        reopened.RequireFresh();
    }

    [Fact]
    public async Task Sp572UnprotectedOrLegacyStateCannotPublish()
    {
        var journal = await Start(true);
        var ack = journal.CommitPull(new(1, [], "page", false), _ => { });
        var saved = consent!;
        consent = null;
        Assert.Throws<JournalRecoveryException>(journal.RequireFresh);
        await Assert.ThrowsAsync<JournalRecoveryException>(() => Start(true));
        Assert.Null(consent);
        consent = string.Join(':', saved.Split(':').Take(3));
        var legacy = await Start(false);
        Assert.Throws<JournalRecoveryException>(legacy.RequireFresh);
        Assert.Throws<JournalRecoveryException>(() => legacy.FinishAcknowledgement(ack));
        Assert.Equal(ack, legacy.ReadPendingAcknowledgement());
        consent = saved;
        var unavailable = new SyncActivation(PathName, () => throw new IOException(), _ => throw new Exception());
        await Assert.ThrowsAsync<IOException>(() => unavailable.OpenAsync(scope, Binding, false,
            () => Task.FromResult(Binding), () => { }, default));
        Assert.Equal(ack, (await Start(false)).ReadPendingAcknowledgement());
    }

    [Fact]
    public async Task Sp572LegacyBindingKeepsEvidenceButCannotAuthorizeWrites()
    {
        consent = Binding;
        var old = new SyncJournal(PathName, scope.Origin, scope.Vault, scope.Device);
        var ack = old.CommitPull(new(1, [], "page", false), _ => { });
        var held = await Start(false);
        Assert.EndsWith(":unverified", consent);
        Assert.Equal(ack, held.ReadPendingAcknowledgement());
        Assert.Throws<JournalRecoveryException>(held.RequireFresh);
        Assert.Throws<JournalRecoveryException>(() => held.FinishAcknowledgement(ack));
        Assert.Throws<InvalidDataException>(() => old.FinishAcknowledgement(ack));
        Assert.Equal(ack, (await Start(true)).ReadPendingAcknowledgement());
    }

    [Fact]
    public async Task Sp572DigestDetectsMissingPacketWithUnchangedGeneration()
    {
        var journal = await Start(true);
        journal.CommitLocal(new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), [], 1, "AQ"));
        var batch = journal.PreparePush()!;
        Assert.Equal(batch.Body, (await Start(false)).PreparePush()!.Body);
        using (var db = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={PathName};Pooling=False"))
        {
            db.Open();
            using var command = db.CreateCommand();
            command.CommandText = "DELETE FROM prepared_push";
            Assert.Equal(1, command.ExecuteNonQuery());
        }
        Assert.Throws<JournalRecoveryException>(() => journal.PreparePush());
        await Assert.ThrowsAsync<JournalRecoveryException>(() => Start(false));
        Assert.Equal(1, journal.PendingCount);
    }

    public void Dispose() => root.Delete(true);
}
