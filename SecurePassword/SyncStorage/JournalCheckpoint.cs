using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;

namespace SecurePassword.SyncStorage;

internal sealed class JournalRecoveryException : InvalidOperationException;

// One protected value holds the entire consent, including a write-ahead
// commitment to the next SQLite state. Never accept the prior state after
// publishing intent: an interrupted commit is indistinguishable from rollback.
internal sealed class JournalCheckpoint(string identity, Func<Task<string?>> read, Func<string, Task> write)
{
    internal string Active(string point) => $"active:{identity}:{point}";
    internal string Intent(string point) => $"intent:{identity}:{point}";

    internal void Require(string expected)
    {
        if (Task.Run(read).GetAwaiter().GetResult() != expected)
            throw new JournalRecoveryException();
    }

    private void Replace(string expected, string next)
    {
        Require(expected);
        Task.Run(() => write(next)).GetAwaiter().GetResult();
        Require(next);
    }

    internal void Prepare(string current, string next) => Replace(Active(current), Intent(next));
    internal void Promote(string point) => Replace(Intent(point), Active(point));
}

public sealed partial class SyncJournal
{
    private JournalCheckpoint? checkpoint;

    internal string CurrentPoint() => Read(Point);

    internal void Attach(JournalCheckpoint protection)
    {
        checkpoint = protection;
        RequireFresh();
    }

    internal void RequireFresh()
    {
        FreshPoint();
    }

    internal string? FreshPoint() => instance is null ? null : Read(VerifyCheckpoint);

    private static void CheckExpected(string? current, string? expected)
    {
        if (expected is not null && current != expected) throw new JournalRecoveryException();
    }

    internal string? AcknowledgementPoint(PendingSyncAcknowledgement pending) => Read(tx =>
    {
        var point = VerifyCheckpoint(tx);
        if (ReadAcknowledgement(tx) != pending) throw new JournalRecoveryException();
        return point;
    });

    // Reopen the current path after staging. Exclude SQLite writers across
    // the short replacement phase, without holding a transaction over I/O
    // to the network or opening another journal connection in the callback.
    internal void CommitProjection(string? expected, Action replace)
    {
        using var connection = Open();
        using var tx = connection.BeginTransaction(deferred: false);
        VerifyScope(tx);
        if (VerifyCheckpoint(tx) != expected) throw new JournalRecoveryException();
        replace();
    }

    internal void EnterRole(bool viewer)
    {
        bool wasViewer = Read(tx =>
        {
            VerifyCheckpoint(tx);
            using var command = Command(tx, "SELECT viewer FROM journal_guard WHERE singleton=1");
            return (long)command.ExecuteScalar()! != 0;
        });
        // A new grant cannot implicitly authorize sending a previous outbox
        // or local edits accumulated while reading. Keep both for reconciliation.
        if (wasViewer && !viewer) throw new JournalRecoveryException();
        if (viewer && !wasViewer)
            Write(tx => Execute(tx, "UPDATE journal_guard SET viewer=1 WHERE singleton=1"));
    }

    private string? VerifyCheckpoint(SqliteTransaction tx)
    {
        if (instance is null) return null;
        if (checkpoint is null) throw new JournalRecoveryException();
        var point = Point(tx);
        checkpoint.Require(checkpoint.Active(point));
        return point;
    }

    private string? PrepareCheckpoint(SqliteTransaction tx, string? current)
    {
        if (current is null) return null;
        using var changes = Command(tx, "SELECT total_changes()");
        if ((long)changes.ExecuteScalar()! == 0) return null;
        if (Execute(tx, """
            UPDATE journal_guard SET generation=generation+1
            WHERE singleton=1 AND generation<9223372036854775807
            """) != 1) throw new JournalRecoveryException();
        var point = Point(tx);
        checkpoint!.Prepare(current, point);
        BeforeCommit?.Invoke();
        return point;
    }

    // Hash ordered logical rows, independent of SQLite page placement.
    // Fixed projections, table/row markers, typed values and length prefixes
    // distinguish empty tables, adjacent strings, ciphertext and integers.
    private static string Point(SqliteTransaction tx)
    {
        using var generation = Command(tx, "SELECT generation FROM journal_guard WHERE singleton=1");
        if (generation.ExecuteScalar() is not long number || number < 0) throw new JournalRecoveryException();
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData("SP057.2/journal/v1"u8);
        Span<byte> size = stackalloc byte[8];
        foreach (var sql in new[]
        {
            "SELECT singleton,origin,vault,device FROM scope ORDER BY singleton",
            "SELECT singleton,id FROM journal_instance ORDER BY singleton",
            "SELECT singleton,generation,viewer FROM journal_guard ORDER BY singleton",
            "SELECT id,record,body FROM revisions ORDER BY id",
            "SELECT child,parent FROM parents ORDER BY child,parent",
            "SELECT position,revision,operation,accepted FROM outbox ORDER BY position",
            "SELECT singleton,id,last_position,body FROM prepared_push ORDER BY singleton",
            "SELECT singleton,cursor,id FROM pending_ack ORDER BY singleton",
            "SELECT singleton,number FROM applied_pages ORDER BY singleton"
        })
        {
            hash.AppendData([0]);
            using var command = Command(tx, sql);
            using var rows = command.ExecuteReader();
            while (rows.Read())
            {
                hash.AppendData([1]);
                for (int i = 0; i < rows.FieldCount; i++)
                {
                    var value = rows.GetValue(i);
                    if (value is long integer)
                    {
                        hash.AppendData([2]);
                        BinaryPrimitives.WriteInt64BigEndian(size, integer);
                        hash.AppendData(size);
                        continue;
                    }
                    byte[] data = value switch
                    {
                        string text => Encoding.UTF8.GetBytes(text),
                        byte[] bytes => bytes,
                        _ => throw new JournalRecoveryException()
                    };
                    hash.AppendData(value is string ? [3] : [4]);
                    BinaryPrimitives.WriteInt64BigEndian(size, data.Length);
                    hash.AppendData(size);
                    hash.AppendData(data);
                }
            }
        }
        return FormattableString.Invariant($"{number}:{Convert.ToHexString(hash.GetHashAndReset())}");
    }
}
