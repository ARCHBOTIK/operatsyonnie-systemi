using System.Buffers.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Data.Sqlite;

namespace SecurePassword.SyncStorage;

public sealed record SyncRevision(Guid OperationId, Guid RecordId, Guid RevisionId,
    Guid[] ParentRevisions, uint KeyEpoch, string Envelope);

public sealed record SyncPullPage(int SchemaVersion, SyncRevision[] Changes, string Cursor, bool HasMore);
public sealed record SyncPushReceipt(Guid BatchId, Guid[] AcceptedOperationIds);
public sealed record PendingSyncBatch(Guid BatchId, byte[] Body, Guid[] Operations);
public sealed record PendingSyncAcknowledgement(string Cursor, Guid IdempotencyKey);
public sealed record SyncScope(Uri Origin, Guid Vault, Guid Device);
internal sealed record SyncPushBody(int SchemaVersion, List<SyncRevision> Changes);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    PropertyNameCaseInsensitive = true, NumberHandling = JsonNumberHandling.AllowReadingFromString)]
[JsonSerializable(typeof(SyncRevision))]
[JsonSerializable(typeof(SyncPushBody))]
internal sealed partial class SyncStorageJson : JsonSerializerContext { }

/// <summary>Persists authenticated encrypted revisions for one server, vault and device.</summary>
public sealed partial class SyncJournal
{
    private const int MaxBodyBytes = 4 * 1024 * 1024;
    private const int MaxEnvelopeCharacters = 349526;
    private const int MaxBatchItems = 100;
    private readonly string connectionString;
    private readonly Guid? instance;
    private readonly (string Origin, string Vault, string Device) scope;
    public SyncScope Scope { get; }
    internal Action? BeforeCommit { private get; init; }

    public SyncJournal(string databasePath, Uri origin, Guid vault, Guid device)
        : this(databasePath, origin, vault, device, null, create: true) { }

    internal SyncJournal(string databasePath, Uri origin, Guid vault, Guid device, Guid? instance,
        bool create = false, bool upgrade = false, Action? guard = null)
    {
        this.instance = instance;
        BeforeCommit = guard;
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        ArgumentNullException.ThrowIfNull(origin);
        if (!Path.IsPathFullyQualified(databasePath) || !origin.IsAbsoluteUri ||
            (origin.Scheme != Uri.UriSchemeHttps && (origin.Scheme != Uri.UriSchemeHttp || !origin.IsLoopback)) ||
            origin.UserInfo.Length != 0 ||
            origin.AbsolutePath != "/" || origin.Query.Length != 0 || origin.Fragment.Length != 0 ||
            vault == Guid.Empty || device == Guid.Empty)
            throw new ArgumentException("Expected a complete local path and sync scope.");

        Scope = new(origin, vault, device);
        scope = (origin.AbsoluteUri, Id(vault), Id(device));
        connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = create ? SqliteOpenMode.ReadWriteCreate : SqliteOpenMode.ReadWrite,
            Pooling = false,
            ForeignKeys = true,
        }.ToString();

        using var connection = Open();
        using var transaction = connection.BeginTransaction(deferred: false);
        using var schemaVersion = Command(transaction, "PRAGMA user_version");
        long version = (long)schemaVersion.ExecuteScalar()!;
        if (version == 0)
        {
            if (!create) throw new InvalidDataException("Missing active journal.");
            using var unknown = Command(transaction,
                "SELECT 1 FROM sqlite_schema LIMIT 1");
            if (unknown.ExecuteScalar() is not null)
                throw new InvalidDataException("This database does not belong to the sync journal.");
            Execute(transaction, Schema);
            Execute(transaction, "INSERT INTO scope VALUES (1,$origin,$vault,$device)",
                ("$origin", scope.Origin), ("$vault", scope.Vault), ("$device", scope.Device));
        }
        else if (version != 1)
            throw new InvalidDataException("Unsupported sync journal version.");

        if (instance is Guid id && (version == 0 || upgrade))
        {
            Execute(transaction, "CREATE TABLE IF NOT EXISTS journal_instance (singleton INTEGER PRIMARY KEY CHECK(singleton=1), id TEXT NOT NULL)");
            Execute(transaction, "INSERT OR IGNORE INTO journal_instance VALUES (1,$id)", ("$id", Id(id)));
        }
        VerifyScope(transaction);
        // Never repair or initialize missing metadata on an active journal.
        if (version == 0 || instance is null)
            Execute(transaction, """
                CREATE TABLE IF NOT EXISTS applied_pages (singleton INTEGER PRIMARY KEY, number INTEGER NOT NULL);
                INSERT OR IGNORE INTO applied_pages VALUES(1,0);
                CREATE UNIQUE INDEX IF NOT EXISTS revision_operations ON revisions(json_extract(CAST(body AS TEXT),'$.operationId'));
                CREATE TABLE IF NOT EXISTS journal_guard (singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    generation INTEGER NOT NULL, viewer INTEGER NOT NULL CHECK(viewer IN (0,1)));
                INSERT OR IGNORE INTO journal_guard VALUES(1,0,0);
                """);
        guard?.Invoke();
        transaction.Commit();
    }

    public int PendingCount => Read(transaction =>
    {
        using var command = Command(transaction, "SELECT COUNT(*) FROM outbox WHERE accepted=0");
        return Convert.ToInt32(command.ExecuteScalar());
    });

    public IReadOnlyList<SyncRevision> ReadHeads(Guid record) => ReadVersions(snapshot => snapshot.Heads(record));

    /// <summary>Commits a locally sealed revision and its outbox entry together.</summary>
    public void CommitLocal(SyncRevision revision) => CommitLocal(revision, false);

    // Offline edits can still refer to the displayed parent when a pull has
    // already committed a competing child. Never rebase them onto unseen heads.
    internal void CommitLocal(SyncRevision revision, bool concurrentEdit, Guid[]? reviewedHeads = null)
    {
        Validate(revision);
        Write(transaction =>
        {
            var expected = ReadHeads(transaction, revision.RecordId).Select(head => head.RevisionId).Order();
            if (reviewedHeads is not null && (concurrentEdit || revision.ParentRevisions.Length < 2 ||
                revision.ParentRevisions.Except(reviewedHeads).Any()))
                throw new InvalidDataException();
            if ((!concurrentEdit || revision.ParentRevisions.Length != 1) &&
                !expected.SequenceEqual((reviewedHeads ?? revision.ParentRevisions).Order()))
                throw new InvalidOperationException("The record changed after its heads were read.");

            var body = JsonSerializer.SerializeToUtf8Bytes(revision, SyncStorageJson.Default.SyncRevision);
            using var limits = Command(transaction, """
                SELECT COUNT(*), COALESCE(SUM(length(revisions.body)),0)
                FROM outbox JOIN revisions ON revisions.id=outbox.revision WHERE accepted=0
                """);
            using (var usage = limits.ExecuteReader())
            {
                usage.Read();
                if (usage.GetInt64(0) >= 12000 || usage.GetInt64(1) + body.Length > 16 * 1024 * 1024)
                    throw new InvalidOperationException("The sync outbox reached its limit.");
            }
            InsertRevision(transaction, revision, body);
            Execute(transaction, "INSERT INTO outbox(revision,operation) VALUES ($revision,$operation)",
                ("$revision", Id(revision.RevisionId)), ("$operation", Id(revision.OperationId)));
            return true;
        });
    }

    /// <summary>Returns the same request bytes and idempotency key until a matching receipt is committed.</summary>
    public PendingSyncBatch? PreparePush() => Write<PendingSyncBatch?>(transaction =>
    {
        var existing = ReadBatch(transaction);
        if (existing is { } saved)
            return new PendingSyncBatch(saved.Id, saved.Body, ReadOperations(transaction, saved.Last));

        var batch = new List<SyncRevision>();
        long last = 0;
        int size = 40;
        using var command = Command(transaction, """
            SELECT position, body FROM outbox JOIN revisions ON revisions.id=outbox.revision
            WHERE accepted=0 ORDER BY position LIMIT 100
            """);
        using (var reader = command.ExecuteReader())
        {
            while (reader.Read())
            {
                var body = reader.GetFieldValue<byte[]>(1);
                if (size + body.Length + 1 > MaxBodyBytes)
                    break;
                size += body.Length + 1;
                batch.Add(ParseRevision(body));
                last = reader.GetInt64(0);
            }
        }
        if (batch.Count == 0)
            return null;

        var key = Guid.NewGuid();
        var request = JsonSerializer.SerializeToUtf8Bytes(new SyncPushBody(1, batch), SyncStorageJson.Default.SyncPushBody);
        if (request.Length > MaxBodyBytes)
            throw new InvalidDataException("The prepared batch exceeds the wire limit.");
        Execute(transaction, "INSERT INTO prepared_push VALUES (1,$key,$last,$body)",
            ("$key", Id(key)), ("$last", last), ("$body", request));
        return new PendingSyncBatch(key, request, batch.Select(revision => revision.OperationId).ToArray());
    });

    public bool ConfirmPush(SyncPushReceipt receipt) => Write(transaction =>
    {
        if (ReadBatch(transaction) is not { } batch || batch.Id != receipt.BatchId ||
            receipt.AcceptedOperationIds is null ||
            !ReadOperations(transaction, batch.Last).SequenceEqual(receipt.AcceptedOperationIds))
            return false;
        Execute(transaction, "UPDATE outbox SET accepted=1 WHERE accepted=0 AND position <= $last",
            ("$last", batch.Last));
        Execute(transaction, "DELETE FROM prepared_push");
        return true;
    });

    /// <summary>Verify each envelope before making the whole page and its pending ACK durable.</summary>
    public PendingSyncAcknowledgement CommitPull(SyncPullPage page, Action<SyncRevision> authenticate)
    {
        ArgumentNullException.ThrowIfNull(authenticate);
        return CommitPull(page, (revision, _) => authenticate(revision));
    }

    internal PendingSyncAcknowledgement CommitPull(SyncPullPage page,
        Action<SyncRevision, Func<Guid, SyncRevision?>> authenticate, string? requestedAt = null) => Write(transaction =>
    {
        ArgumentNullException.ThrowIfNull(authenticate);
        if (page.SchemaVersion != 1 || page.Changes is null || page.Changes.Length > MaxBatchItems ||
            page.Cursor is null || page.Cursor.Length is < 1 or > 512 || page.Cursor.Any(c => !IsBase64Url(c)))
            throw new InvalidDataException("Invalid sync page.");
        if (ReadAcknowledgement(transaction) is not null)
            throw new InvalidOperationException("Finish or recover the earlier acknowledgement before pulling again.");

        // Count the real UTF-8 frame (including cursor and boolean) and reuse
        // each canonical revision body. Only adjacent elements need a comma.
        int size = JsonSerializer.SerializeToUtf8Bytes(page with { Changes = [] },
            SyncHttpJson.Default.SyncPullPage).Length + Math.Max(0, page.Changes.Length - 1);
        foreach (var revision in page.Changes)
        {
            Validate(revision);
            var snapshot = revision with { ParentRevisions = revision.ParentRevisions.ToArray() };
            var body = JsonSerializer.SerializeToUtf8Bytes(snapshot, SyncStorageJson.Default.SyncRevision);
            size += body.Length;
            if (size > MaxBodyBytes)
                throw new InvalidDataException("The sync page exceeds the wire limit.");
            authenticate(snapshot with { ParentRevisions = snapshot.ParentRevisions.ToArray() }, id => Find(transaction, id));
            InsertRevision(transaction, snapshot, body);
        }

        var pending = new PendingSyncAcknowledgement(page.Cursor, Guid.NewGuid());
        Execute(transaction, "INSERT INTO pending_ack VALUES (1,$cursor,$key)",
            ("$cursor", pending.Cursor), ("$key", Id(pending.IdempotencyKey)));
        return pending;
    }, requestedAt);

    public PendingSyncAcknowledgement? ReadPendingAcknowledgement() => Read(ReadAcknowledgement);

    /// <summary>Used only after a matching successful ACK.</summary>
    public bool FinishAcknowledgement(PendingSyncAcknowledgement pending) =>
        FinishAcknowledgement(pending, AcknowledgementResult.Committed);

    internal bool FinishAcknowledgement(PendingSyncAcknowledgement pending, AcknowledgementResult result,
        string? expected = null) => Write(transaction =>
    {
        if (result is not (AcknowledgementResult.Committed or AcknowledgementResult.CursorExpired)) return false;
        if (Execute(transaction, "DELETE FROM pending_ack WHERE cursor=$cursor AND id=$id",
            ("$cursor", pending.Cursor), ("$id", Id(pending.IdempotencyKey))) != 1) return false;
        // ADR-018: expiry retires the request, but only 204 advances progress.
        if (result == AcknowledgementResult.Committed)
            Execute(transaction, "UPDATE applied_pages SET number=number+1");
        return true;
    }, expected);

    internal long AppliedPages => Read(tx =>
    {
        using var cmd = Command(tx, "SELECT number FROM applied_pages WHERE singleton=1");
        return (long)cmd.ExecuteScalar()!;
    });

    internal SyncRevision? Find(Guid revision) => ReadVersions(snapshot => snapshot.Find(revision));

    private static SyncRevision? Find(SqliteTransaction tx, Guid revision)
    {
        using var cmd = Command(tx, "SELECT body FROM revisions WHERE id=$id", ("$id", Id(revision)));
        return cmd.ExecuteScalar() is byte[] body ? ParseRevision(body) : null;
    }

    // Display-only count before reconnecting. Never use unverified scope for dispatch.
    internal static int CountWaiting(string path)
    {
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path, Mode = SqliteOpenMode.ReadOnly, Pooling = false
        }.ToString());
        db.Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = "SELECT (SELECT COUNT(*) FROM outbox WHERE accepted=0) + (SELECT COUNT(*) FROM pending_ack)";
        return Convert.ToInt32(cmd.ExecuteScalar());
    }

    private static bool IsLocal(SqliteTransaction tx, Guid revision)
    {
        using var cmd = Command(tx, "SELECT 1 FROM outbox WHERE revision=$id", ("$id", Id(revision)));
        return cmd.ExecuteScalar() is not null;
    }

    // The lookup functions are valid only inside the read transaction. Legacy
    // journals without an attached checkpoint remain readable for inspection.
    internal (long Waiting, long Accepted, bool Prepared, bool Pending, long Conflicts) Inventory() => Read(tx =>
    {
        VerifyCheckpoint(tx);
        using var command = Command(tx, """
            SELECT (SELECT COUNT(*) FROM outbox WHERE accepted=0),
                   (SELECT COUNT(*) FROM outbox WHERE accepted=1),
                   (SELECT COUNT(*) FROM (
                       SELECT record FROM revisions r
                       WHERE NOT EXISTS (SELECT 1 FROM parents p WHERE p.parent=r.id)
                       GROUP BY record HAVING COUNT(*) > 1))
            """);
        var prepared = ReadBatch(tx) is not null;
        var pending = ReadAcknowledgement(tx) is not null;
        using var row = command.ExecuteReader();
        if (!row.Read()) throw new JournalRecoveryException();
        return (row.GetInt64(0), row.GetInt64(1), prepared, pending, row.GetInt64(2));
    });

    internal sealed class VersionSnapshot(SqliteTransaction tx)
    {
        internal List<SyncRevision> AllHeads() => SyncJournal.AllHeads(tx);
        internal IReadOnlyList<SyncRevision> Heads(Guid record) => ReadHeads(tx, record);
        internal SyncRevision? Find(Guid revision) => SyncJournal.Find(tx, revision);
        internal bool IsLocal(Guid revision) => SyncJournal.IsLocal(tx, revision);
    }

    internal T ReadVersions<T>(Func<VersionSnapshot, T> read, string? expected = null) => Read(tx =>
    {
        if (checkpoint is not null || expected is not null)
            CheckExpected(VerifyCheckpoint(tx), expected);
        return read(new VersionSnapshot(tx));
    });

    internal List<SyncRevision> AllHeads() => ReadVersions(snapshot => snapshot.AllHeads());

    private static List<SyncRevision> AllHeads(SqliteTransaction tx)
    {
        using var cmd = Command(tx, """
            SELECT body FROM revisions r WHERE NOT EXISTS (SELECT 1 FROM parents p WHERE p.parent=r.id)
            ORDER BY record,id
            """);
        using var rows = cmd.ExecuteReader();
        var result = new List<SyncRevision>();
        while (rows.Read()) result.Add(ParseRevision(rows.GetFieldValue<byte[]>(0)));
        return result;
    }

    private SqliteConnection Open()
    {
        var connection = new SqliteConnection(connectionString);
        try
        {
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = "PRAGMA synchronous=FULL; PRAGMA max_page_count=65536";
            command.ExecuteNonQuery();
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private T Write<T>(Func<SqliteTransaction, T> action, string? expected = null)
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction(deferred: false);
        VerifyScope(transaction);
        var current = VerifyCheckpoint(transaction);
        CheckExpected(current, expected);
        T value = action(transaction);
        BeforeCommit?.Invoke();
        var intent = PrepareCheckpoint(transaction, current);
        transaction.Commit();
        if (intent is not null) checkpoint!.Promote(intent);
        return value;
    }

    private T Read<T>(Func<SqliteTransaction, T> action)
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction(deferred: true);
        VerifyScope(transaction);
        return action(transaction);
    }

    private void VerifyScope(SqliteTransaction transaction)
    {
        using var version = Command(transaction, "PRAGMA user_version");
        if ((long)version.ExecuteScalar()! != 1)
            throw new InvalidDataException("Unsupported sync journal version.");
        using var identity = Command(transaction,
            "SELECT 1 FROM scope WHERE singleton=1 AND origin=$origin AND vault=$vault AND device=$device",
            ("$origin", scope.Origin), ("$vault", scope.Vault), ("$device", scope.Device));
        if (identity.ExecuteScalar() is null)
            throw new InvalidDataException("This journal belongs to a different sync scope.");
        using var table = Command(transaction, "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='journal_instance'");
        if (instance is null && table.ExecuteScalar() is not null)
            throw new InvalidDataException("Protected journal requires activation.");
        if (instance is Guid id)
        {
            if (table.ExecuteScalar() is null) throw new InvalidDataException("Missing journal identity.");
            using var marker = Command(transaction, "SELECT id FROM journal_instance WHERE singleton=1");
            if (marker.ExecuteScalar() as string != Id(id)) throw new InvalidDataException("Journal instance changed.");
        }
    }

    private static void InsertRevision(SqliteTransaction transaction, SyncRevision revision, byte[] body)
    {
        using var existing = Command(transaction, "SELECT body FROM revisions WHERE id=$id",
            ("$id", Id(revision.RevisionId)));
        if (existing.ExecuteScalar() is byte[] saved)
        {
            if (!saved.AsSpan().SequenceEqual(body))
                throw new InvalidDataException("A repeated revision changed.");
            return;
        }

        Execute(transaction, "INSERT INTO revisions VALUES ($id,$record,$body)",
            ("$id", Id(revision.RevisionId)), ("$record", Id(revision.RecordId)), ("$body", body));
        foreach (var parent in revision.ParentRevisions)
        {
            int inserted = Execute(transaction, """
                INSERT INTO parents SELECT $child,id FROM revisions WHERE id=$parent AND record=$record
                """, ("$child", Id(revision.RevisionId)), ("$parent", Id(parent)), ("$record", Id(revision.RecordId)));
            if (inserted == 0)
                throw new InvalidDataException("A parent is missing or belongs to a different record.");
        }
    }

    private static List<SyncRevision> ReadHeads(SqliteTransaction transaction, Guid record)
    {
        using var command = Command(transaction, """
            SELECT r.body FROM revisions r WHERE r.record=$record
                AND NOT EXISTS (SELECT 1 FROM parents p WHERE p.parent=r.id)
            ORDER BY r.id
            """, ("$record", Id(record)));
        using var reader = command.ExecuteReader();
        var heads = new List<SyncRevision>();
        while (reader.Read())
            heads.Add(ParseRevision(reader.GetFieldValue<byte[]>(0)));
        return heads;
    }

    private static (Guid Id, long Last, byte[] Body)? ReadBatch(SqliteTransaction transaction)
    {
        using var command = Command(transaction, "SELECT id,last_position,body FROM prepared_push WHERE singleton=1");
        using var row = command.ExecuteReader();
        return row.Read() ? (Guid.Parse(row.GetString(0)), row.GetInt64(1), row.GetFieldValue<byte[]>(2)) : null;
    }

    private static Guid[] ReadOperations(SqliteTransaction transaction, long last)
    {
        using var command = Command(transaction,
            "SELECT operation FROM outbox WHERE accepted=0 AND position<=$last ORDER BY position", ("$last", last));
        using var reader = command.ExecuteReader();
        var operations = new List<Guid>();
        while (reader.Read())
            operations.Add(Guid.Parse(reader.GetString(0)));
        return operations.ToArray();
    }

    private static PendingSyncAcknowledgement? ReadAcknowledgement(SqliteTransaction transaction)
    {
        using var command = Command(transaction, "SELECT cursor,id FROM pending_ack WHERE singleton=1");
        using var row = command.ExecuteReader();
        return row.Read() ? new(row.GetString(0), Guid.Parse(row.GetString(1))) : null;
    }

    private static SqliteCommand Command(SqliteTransaction transaction, string sql, params (string Key, object Value)[] parameters)
    {
        var command = transaction.Connection!.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        foreach (var (key, value) in parameters)
            command.Parameters.AddWithValue(key, value);
        return command;
    }

    private static int Execute(SqliteTransaction transaction, string sql, params (string Key, object Value)[] parameters)
    {
        using var command = Command(transaction, sql, parameters);
        return command.ExecuteNonQuery();
    }

    private static SyncRevision ParseRevision(byte[] body) =>
        JsonSerializer.Deserialize(body, SyncStorageJson.Default.SyncRevision) ?? throw new InvalidDataException("Invalid stored revision.");

    private static bool IsBase64Url(char c) => char.IsAsciiLetterOrDigit(c) || c is '-' or '_';

    internal static void Validate(SyncRevision revision)
    {
        if (revision is null || revision.OperationId == Guid.Empty || revision.RecordId == Guid.Empty ||
            revision.RevisionId == Guid.Empty || revision.KeyEpoch is 0 or > int.MaxValue ||
            revision.ParentRevisions is null || revision.ParentRevisions.Length > 8 ||
            revision.ParentRevisions.Any(id => id == Guid.Empty || id == revision.RevisionId) ||
            revision.ParentRevisions.Distinct().Count() != revision.ParentRevisions.Length ||
            revision.Envelope is null || revision.Envelope.Length is < 1 or > MaxEnvelopeCharacters ||
            revision.Envelope.Any(c => !IsBase64Url(c)) ||
            !Base64Url.IsValid(revision.Envelope, out int bytes) || bytes is < 1 or > 262144 ||
            Base64Url.EncodeToString(Base64Url.DecodeFromChars(revision.Envelope)) != revision.Envelope)
            throw new InvalidDataException("Invalid encrypted revision.");
    }

    private static string Id(Guid id) => id.ToString("D");

    private const string Schema = """
        CREATE TABLE scope (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            origin TEXT NOT NULL, vault TEXT NOT NULL, device TEXT NOT NULL
        );
        CREATE TABLE revisions (id TEXT PRIMARY KEY NOT NULL, record TEXT NOT NULL, body BLOB NOT NULL);
        CREATE INDEX revisions_record ON revisions(record);
        CREATE TABLE parents (
            child TEXT NOT NULL REFERENCES revisions(id), parent TEXT NOT NULL REFERENCES revisions(id),
            PRIMARY KEY(child,parent), CHECK(child<>parent)
        );
        CREATE INDEX parents_parent ON parents(parent);
        CREATE TABLE outbox (
            position INTEGER PRIMARY KEY, revision TEXT NOT NULL UNIQUE REFERENCES revisions(id),
            operation TEXT NOT NULL UNIQUE, accepted INTEGER NOT NULL DEFAULT 0 CHECK(accepted IN (0,1))
        );
        CREATE INDEX outbox_pending ON outbox(accepted,position);
        CREATE TABLE prepared_push (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), id TEXT NOT NULL,
            last_position INTEGER NOT NULL REFERENCES outbox(position), body BLOB NOT NULL
        );
        CREATE TABLE pending_ack (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), cursor TEXT NOT NULL, id TEXT NOT NULL
        );
        PRAGMA user_version=1;
        """;
}
