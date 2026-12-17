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

    public void Dispose() => root.Delete(true);
}
