using System.Buffers.Binary;
using Microsoft.Data.Sqlite;
using SecurePassword.SyncStorage;
using Xunit;

namespace SecurePassword.Tests;

public sealed class NonceReservationLedgerTests : IDisposable
{
    private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory("sp-nonce-");
    private readonly NonceWriterBinding binding = new(Guid.NewGuid(), 1, new string('a', 64), 13, 300);
    private string PathFor(string name = "local.sqlite") => Path.Combine(directory.FullName, name);

    // Synthetic authority only. It models the required CAS/budget semantics,
    // not persistence, platform rollback resistance or real writer enrollment.
    private sealed class SyntheticAnchor : INonceReservationAnchor
    {
        private readonly object gate = new();
        private readonly Dictionary<NonceWriterBinding, uint> counters = [];
        private uint used;
        internal bool LoseNextReply;
        internal void Enroll(NonceWriterBinding value, uint counter = 0) => counters.Add(value, counter);
        public void Advance(NonceWriterBinding value, uint expectedCounter)
        {
            lock (gate)
            {
                if (!counters.TryGetValue(value, out var current) || current != expectedCounter || used >= value.Budget)
                    throw new NonceReservationUnavailableException();
                counters[value] = checked(current + 1);
                used++;
                if (LoseNextReply)
                {
                    LoseNextReply = false;
                    throw new IOException("Synthetic lost anchor response.");
                }
            }
        }
    }

    private void Provision(NonceWriterBinding value, string? path = null, long counter = 0)
    {
        using var db = Open(path ?? PathFor());
        using var command = db.CreateCommand();
        command.CommandText = """
            CREATE TABLE IF NOT EXISTS nonce_writer (
                vault TEXT NOT NULL, epoch INTEGER NOT NULL, key_id TEXT NOT NULL,
                writer INTEGER NOT NULL, budget INTEGER NOT NULL, counter INTEGER NOT NULL,
                PRIMARY KEY(key_id,writer));
            INSERT INTO nonce_writer VALUES ($vault,$epoch,$key,$writer,$budget,$counter);
            """;
        command.Parameters.AddWithValue("$vault", value.Vault.ToString("D"));
        command.Parameters.AddWithValue("$epoch", (long)value.Epoch);
        command.Parameters.AddWithValue("$key", value.KeyId);
        command.Parameters.AddWithValue("$writer", (long)value.Writer);
        command.Parameters.AddWithValue("$budget", (long)value.Budget);
        command.Parameters.AddWithValue("$counter", counter);
        command.ExecuteNonQuery();
    }

    private static SqliteConnection Open(string path)
    {
        var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
        db.Open();
        return db;
    }

    private NonceReservationLedger Ledger(INonceReservationAnchor? anchor = null,
        NonceWriterBinding? value = null, string? path = null) => new(path ?? PathFor(), value ?? binding, anchor);

    [Fact]
    public async Task ParallelInstancesAndWritersShareBudgetAndPreserveFormatAcrossReopen()
    {
        var second = binding with { Writer = 14 };
        Provision(binding);
        Provision(second);
        var anchor = new SyntheticAnchor();
        anchor.Enroll(binding);
        anchor.Enroll(second);
        var allocations = await Task.WhenAll(Enumerable.Range(0, 240).Select(i =>
            Task.Run(() => Ledger(anchor, i % 2 == 0 ? binding : second).Reserve())));
        Assert.Equal(240, allocations.Select(Convert.ToHexString).Distinct().Count());
        Assert.All(allocations, nonce =>
        {
            Assert.Equal(12, nonce.Length);
            Assert.Contains(BinaryPrimitives.ReadUInt32BigEndian(nonce), new uint[] { 13, 14 });
            Assert.InRange(BinaryPrimitives.ReadUInt64BigEndian(nonce.AsSpan(4)), 1UL, 120UL);
        });
        for (var i = 0; i < 60; i++) Ledger(anchor).Reserve();
        Assert.Throws<NonceReservationUnavailableException>(() => Ledger(anchor, second).Reserve());
    }

    [Fact]
    public void RestoredSnapshotAndClonedLocalStateCannotReuseAReservedNonce()
    {
        Provision(binding);
        var anchor = new SyntheticAnchor();
        anchor.Enroll(binding);
        File.Copy(PathFor(), PathFor("snapshot.sqlite"));
        Ledger(anchor).Reserve();
        File.Copy(PathFor("snapshot.sqlite"), PathFor(), overwrite: true);
        Assert.Throws<NonceReservationUnavailableException>(() => Ledger(anchor).Reserve());
        Assert.Throws<NonceReservationUnavailableException>(() => Ledger(anchor, path: PathFor("snapshot.sqlite")).Reserve());
    }

    [Fact]
    public void LostAnchorReplyBurnsTheCounterAndBlocksRetries()
    {
        Provision(binding);
        var anchor = new SyntheticAnchor { LoseNextReply = true };
        anchor.Enroll(binding);
        Assert.Throws<NonceReservationUnavailableException>(() => Ledger(anchor).Reserve());
        Assert.Throws<NonceReservationUnavailableException>(() => Ledger(anchor).Reserve());
    }

    [Fact]
    public void FailedLocalCommitAfterAnchorAdvanceBlocksRetriesEvenAfterReopen()
    {
        Provision(binding);
        using (var db = Open(PathFor()))
        using (var command = db.CreateCommand())
        {
            command.CommandText = "CREATE TRIGGER simulate_storage_failure BEFORE UPDATE ON nonce_writer BEGIN SELECT RAISE(ABORT,'synthetic'); END";
            command.ExecuteNonQuery();
        }
        var anchor = new SyntheticAnchor();
        anchor.Enroll(binding);
        Assert.Throws<NonceReservationUnavailableException>(() => Ledger(anchor).Reserve());
        using (var db = Open(PathFor()))
        using (var command = db.CreateCommand())
        {
            command.CommandText = "DROP TRIGGER simulate_storage_failure";
            command.ExecuteNonQuery();
        }
        Assert.Throws<NonceReservationUnavailableException>(() => Ledger(anchor).Reserve());
    }

    [Fact]
    public void MissingAnchorAndMissingCorruptOrUnenrolledStateNeverCreateAReservation()
    {
        Assert.Throws<NonceReservationUnavailableException>(() => Ledger().Reserve());
        Assert.False(File.Exists(PathFor()));
        File.WriteAllText(PathFor(), "synthetic corruption");
        Assert.Throws<NonceReservationUnavailableException>(() => Ledger().Reserve());
        File.Delete(PathFor());
        Provision(binding);
        Assert.Throws<NonceReservationUnavailableException>(() => Ledger().Reserve());
        Assert.Throws<NonceReservationUnavailableException>(() => Ledger(new SyntheticAnchor()).Reserve());
    }

    [Fact]
    public void EpochKeyWriterScopeAndBudgetCannotBeReboundToOldState()
    {
        Provision(binding);
        var anchor = new SyntheticAnchor();
        anchor.Enroll(binding);
        var changed = new[] { binding with { Epoch = 2 }, binding with { KeyId = new string('b', 64) },
            binding with { Vault = Guid.NewGuid() }, binding with { Writer = 14 }, binding with { Budget = 301 } };
        foreach (var value in changed)
            Assert.Throws<NonceReservationUnavailableException>(() => Ledger(anchor, value).Reserve());
        Assert.Equal(1UL, BinaryPrimitives.ReadUInt64BigEndian(Ledger(anchor).Reserve().AsSpan(4)));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(4294967295L)]
    [InlineData(300)]
    public void InvalidOrExhaustedCountersFailClosed(long counter)
    {
        Provision(binding, counter: counter);
        Assert.Throws<NonceReservationUnavailableException>(() => Ledger(new SyntheticAnchor()).Reserve());
    }

    public void Dispose() => directory.Delete(recursive: true);
}
