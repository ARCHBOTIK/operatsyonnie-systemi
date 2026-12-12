using System.Buffers.Binary;
using Microsoft.Data.Sqlite;

namespace SecurePassword.SyncStorage;

// KeyId is the SHA-256 commitment to the actual independent epoch key. The
// provisioning authority must register each writer once for that key, across
// all installations/clones, and enforce the aggregate invocation budget.
internal sealed record NonceWriterBinding(Guid Vault, uint Epoch, string KeyId, uint Writer, uint Budget);

internal interface INonceReservationAnchor
{
    // Atomically compare the registered binding and counter, then durably burn
    // expectedCounter+1 BEFORE returning. This state must survive client rollback,
    // cloning and power loss. Also charge the key-wide budget across all writers.
    // Throw on missing enrollment, revocation, exhaustion or uncertain outcome.
    // A second SQLite file, SecureStorage or an in-memory counter is NOT an anchor.
    void Advance(NonceWriterBinding binding, uint expectedCounter);
}

internal sealed class NonceReservationUnavailableException() : InvalidOperationException(
    "Safe nonce reservation is unavailable; encryption requires re-enrollment with a fresh independent key epoch.");

// No supported platform anchor is configured. Never silently substitute a
// process-local counter or a value protected only against disclosure.
internal sealed class UnavailableNonceReservationAnchor : INonceReservationAnchor
{
    public void Advance(NonceWriterBinding binding, uint expectedCounter) =>
        throw new NonceReservationUnavailableException();
}

// Conditional reservation core; not a claim of Android/Windows rollback resistance.
// Opens only already provisioned state. No initialization, reset or auto-repair.
// The enrollment/anchor adapter remains a release blocker (see SP-056-report.md).
internal sealed class NonceReservationLedger
{
    private readonly string connectionString;
    private readonly NonceWriterBinding binding;
    private readonly INonceReservationAnchor anchor;

    // Called only after an authenticated writer registration. Existing state is
    // never reset. A missing file starts at zero; an already advanced external
    // anchor will refuse it, rather than infer an unsafe high-water mark.
    internal static void Provision(string path, NonceWriterBinding binding)
    {
        _ = new NonceReservationLedger(path, binding);
        if (File.Exists(path)) return;
        using (new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { }
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path,
            Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString());
        db.Open();
        using var command = db.CreateCommand();
        command.CommandText = "PRAGMA synchronous=FULL"; command.ExecuteNonQuery();
        using var tx = db.BeginTransaction(deferred: false); command.Transaction = tx;
        command.CommandText = """
            CREATE TABLE nonce_writer(vault TEXT NOT NULL,epoch INTEGER NOT NULL,key_id TEXT NOT NULL,
              writer INTEGER NOT NULL,budget INTEGER NOT NULL,counter INTEGER NOT NULL CHECK(counter>=0 AND counter<=4294967295),
              PRIMARY KEY(key_id,writer));
            INSERT INTO nonce_writer VALUES($vault,$epoch,$key,$writer,$budget,0);
            """;
        command.Parameters.AddWithValue("$vault", binding.Vault.ToString("D"));
        command.Parameters.AddWithValue("$epoch", (long)binding.Epoch);
        command.Parameters.AddWithValue("$key", binding.KeyId);
        command.Parameters.AddWithValue("$writer", (long)binding.Writer);
        command.Parameters.AddWithValue("$budget", (long)binding.Budget);
        command.ExecuteNonQuery(); tx.Commit();
    }

    internal NonceReservationLedger(string path, NonceWriterBinding binding,
        INonceReservationAnchor? anchor = null)
    {
        if (!Path.IsPathFullyQualified(path) || binding.Vault == Guid.Empty ||
            binding.Epoch is 0 or > int.MaxValue || binding.Writer == 0 || binding.Budget == 0 ||
            binding.KeyId is not { Length: 64 } ||
            binding.KeyId.Any(c => c is not (>= '0' and <= '9' or >= 'a' and <= 'f')))
            throw new ArgumentException("Expected a provisioned nonce writer binding.");
        this.binding = binding;
        this.anchor = anchor ?? new UnavailableNonceReservationAnchor();
        connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = path, Mode = SqliteOpenMode.ReadWrite, Pooling = false,
            DefaultTimeout = 5,
        }.ToString();
    }

    internal byte[] Reserve()
    {
        try
        {
            using var connection = new SqliteConnection(connectionString);
            connection.Open();
            using (var durability = connection.CreateCommand())
            {
                durability.CommandText = "PRAGMA synchronous=FULL";
                durability.ExecuteNonQuery();
            }
            using var transaction = connection.BeginTransaction(deferred: false);
            using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = """
                SELECT counter FROM nonce_writer
                WHERE vault=$vault AND epoch=$epoch AND key_id=$key AND writer=$writer AND budget=$budget
                """;
            command.Parameters.AddWithValue("$vault", binding.Vault.ToString("D"));
            command.Parameters.AddWithValue("$epoch", (long)binding.Epoch);
            command.Parameters.AddWithValue("$key", binding.KeyId);
            command.Parameters.AddWithValue("$writer", (long)binding.Writer);
            command.Parameters.AddWithValue("$budget", (long)binding.Budget);
            var value = command.ExecuteScalar();
            if (value is not long counter || counter < 0 || counter >= uint.MaxValue || counter >= binding.Budget)
                throw new NonceReservationUnavailableException();

            // Even if this call commits remotely then throws, no nonce escapes.
            // A retry must be refused by the anchor because the local counter is stale.
            anchor.Advance(binding, (uint)counter);
            command.CommandText = """
                UPDATE nonce_writer SET counter=counter+1
                WHERE vault=$vault AND epoch=$epoch AND key_id=$key AND writer=$writer AND budget=$budget AND counter=$counter
                """;
            command.Parameters.AddWithValue("$counter", counter);
            if (command.ExecuteNonQuery() != 1) throw new NonceReservationUnavailableException();
            transaction.Commit();

            // Match ADR-007: uint32 writer || uint64 counter, both big-endian.
            var nonce = new byte[12];
            BinaryPrimitives.WriteUInt32BigEndian(nonce, binding.Writer);
            BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4), (ulong)counter + 1);
            return nonce;
        }
        catch (Exception error) when (error is not NonceReservationUnavailableException)
        {
            // Do not leak database paths, provider exceptions or remote responses.
            throw new NonceReservationUnavailableException();
        }
    }
}
