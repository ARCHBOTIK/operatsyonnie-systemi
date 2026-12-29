using System.Buffers.Binary;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecurePassword.SyncStorage;
using SecurePassword.Views.History;
using SyncEnvelope = global::SyncPrototype.SyncEnvelope;
using Sealed = global::SyncPrototype.Sealed;

namespace SecurePassword.Views.Sync;

// Only the encrypted payload carries fields, category, deletion or a timestamp.
// The projection never accepts a peer's local integer ID or dirty state.
internal sealed record VaultValue(string Title, string[] Fields, DateTime Created, DateTime Updated,
    DateOnly? Due, int? Reminder);
internal sealed record VaultEvent(string Category, string Kind, Guid[] Parents, VaultValue? Value, Guid Operation);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    AllowDuplicateProperties = false, RespectRequiredConstructorParameters = true)]
[JsonSerializable(typeof(VaultEvent))]
internal sealed partial class VaultEventJson : JsonSerializerContext { }

internal sealed partial class VaultProjection(SecureRepository<PasswordEntry> passwords,
    SecureRepository<CardEntry> cards, SecureRepository<NoteEntry> notes)
{
    internal IEnumerable<IHasID> Entries() =>
        passwords.Tracked().Cast<IHasID>().Concat(cards.Tracked()).Concat(notes.Tracked());

    internal int Dirty => passwords.DirtyCount() + cards.DirtyCount() + notes.DirtyCount();

    internal static string Category(IHasID row) => row switch
    {
        PasswordEntry => "password", CardEntry => "card", NoteEntry => "note",
        _ => throw new InvalidDataException()
    };

    internal static VaultValue? Value(IHasID row) => row.Sync!.Deleted ? null : row switch
    {
        PasswordEntry x => new(x.Title, [x.Login, x.Password, x.ServiceName],
            x.CreatedAt, x.UpdatedAt, x.SecretDueDate, x.SecretReminderDays),
        CardEntry x => new(x.Title, [x.CardNumber, x.CardHolder, x.ExpiryDate, x.Cvv, x.BankName],
            x.CreatedAt, x.UpdatedAt, x.SecretDueDate, x.SecretReminderDays),
        NoteEntry x => new(x.Title, [x.Content], x.CreatedAt, x.UpdatedAt, x.SecretDueDate, x.SecretReminderDays),
        _ => throw new InvalidDataException()
    };

    internal bool MarkSealed(IHasID row, Action commit, Action guard) => row switch
    {
        PasswordEntry => passwords.MarkSealed(row.Sync!, commit, guard),
        CardEntry => cards.MarkSealed(row.Sync!, commit, guard),
        NoteEntry => notes.MarkSealed(row.Sync!, commit, guard),
        _ => throw new InvalidDataException()
    };

    internal sealed record Rows(List<PasswordEntry> Passwords, List<CardEntry> Cards, List<NoteEntry> Notes,
        HashSet<Guid> Conflicts);

    internal static Rows Prepare(List<(SyncRevision Revision, VaultEvent Data)> heads, bool viewer,
        ILookup<Guid, IHasID> existing, Func<Guid, (SyncRevision Revision, VaultEvent Data)> saved)
    {
        HashSet<Guid> conflicts = [];
        List<PasswordEntry> p = [];
        List<CardEntry> c = [];
        List<NoteEntry> n = [];
        foreach (var group in heads.GroupBy(x => x.Revision.RecordId))
        {
            var (revision, data) = group.First();
            if (group.Any(x => x.Data.Category != data.Category) ||
                existing[group.Key].Any(item => Category(item) != data.Category))
                throw new InvalidDataException();
            // The journal is the durable conflict projection. Until explicit
            // review keep the displayed local version, never pick a winner.
            if (group.Count() > 1)
            {
                if (!viewer) continue;
                conflicts.Add(group.Key);
                // A displayed version can be a head or an older ancestor.
                foreach (var displayed in existing[group.Key].Where(x => !x.Sync!.Dirty))
                {
                    var (prior, value) = saved(displayed.Sync!.Revision);
                    if (prior.RecordId != group.Key || value.Category != Category(displayed))
                        throw new InvalidDataException();
                    Add(prior, value);
                }
                continue;
            }
            Add(revision, data);
        }
        return new(p, c, n, conflicts);

        void Add(SyncRevision revision, VaultEvent data)
        {
            var value = data.Value;
            var stamp = new VaultRevision(revision.RecordId, revision.RevisionId, null, value is null, false) { ReadOnly = viewer };
            switch (data.Category)
            {
                case "password":
                    p.Add(value is null ? new() { Sync = stamp } : new()
                    {
                        Sync = stamp, Title = value.Title, Login = value.Fields[0], Password = value.Fields[1],
                        ServiceName = value.Fields[2], CreatedAt = value.Created, UpdatedAt = value.Updated,
                        SecretDueDate = value.Due, SecretReminderDays = value.Reminder
                    });
                    break;
                case "card":
                    c.Add(value is null ? new() { Sync = stamp } : new()
                    {
                        Sync = stamp, Title = value.Title, CardNumber = value.Fields[0], CardHolder = value.Fields[1],
                        ExpiryDate = value.Fields[2], Cvv = value.Fields[3], BankName = value.Fields[4],
                        CreatedAt = value.Created, UpdatedAt = value.Updated,
                        SecretDueDate = value.Due, SecretReminderDays = value.Reminder
                    });
                    break;
                case "note":
                    n.Add(value is null ? new() { Sync = stamp } : new()
                    {
                        Sync = stamp, Title = value.Title, Content = value.Fields[0], CreatedAt = value.Created,
                        UpdatedAt = value.Updated, SecretDueDate = value.Due, SecretReminderDays = value.Reminder
                    });
                    break;
                default: throw new InvalidDataException();
            }
        }
    }

    internal void Apply(Rows rows, Action guard, bool viewer, IReadOnlyDictionary<Guid, Guid?> oversized,
        Action<Action> commit)
    {
        bool pChanged = false, cChanged = false, nChanged = false;
        try
        {
            // Fixed lock order. Stage and check every changed file before replacing
            // the first one. A crash during replacement leaves the ACK for replay.
            lock (passwords.ProjectionGate)
            lock (cards.ProjectionGate)
            lock (notes.ProjectionGate)
            {
                guard();
                using var p = passwords.PrepareProjection(rows.Passwords, viewer, oversized, rows.Conflicts);
                using var c = cards.PrepareProjection(rows.Cards, viewer, oversized, rows.Conflicts);
                using var n = notes.PrepareProjection(rows.Notes, viewer, oversized, rows.Conflicts);
                if (p is null && c is null && n is null) return;
                guard();
                commit(() =>
                {
                    if (p is not null) passwords.CheckReplacement();
                    if (c is not null) cards.CheckReplacement();
                    if (n is not null) notes.CheckReplacement();
                    if (p is not null) { p.Commit(); pChanged = true; }
                    if (c is not null) { c.Commit(); cChanged = true; }
                    if (n is not null) { n.Commit(); nChanged = true; }
                });
            }
        }
        finally
        {
            // Invalidate every committed category outside all locks. Observers
            // cannot mask the original I/O error or suppress another category.
            if (pChanged) passwords.NotifyProjected();
            if (cChanged) cards.NotifyProjected();
            if (nChanged) notes.NotifyProjected();
        }
    }
}

internal sealed class ResolutionSizeException()
    : Exception("The selected resolution exceeds the allowed size with its required parents.");

internal sealed record VaultSyncResult(int Confirmed, long Applied, int Pending, ReviewSnapshot? Review,
    bool Viewer = false, int Oversized = 0);

// One invocation owns one freshly authenticated scope/epoch, never a cached login.
internal sealed class VaultSync(SyncJournal journal, ISyncChannel channel, VaultProjection vault,
    ActiveSyncEpoch epoch, Func<CancellationToken, Task<byte[]>>? reserve, Action requireCurrent)
{
    private ReviewSnapshot? conflict;
    private void Guard(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        requireCurrent();
        epoch.RequireCurrent();
    }

    private static void Validate(VaultEvent data, Guid operation, Guid[] parents)
    {
        int count = data.Category switch { "password" => 3, "card" => 5, "note" => 1, _ => -1 };
        if (count < 0 || data.Operation != operation || data.Parents is null || !data.Parents.SequenceEqual(parents)
            || data.Kind != (data.Value is null ? "delete" : parents.Length switch { 0 => "create", 1 => "update", _ => "resolve" }))
            throw new InvalidDataException();
        if (data.Value is { } v && (v.Title is null || v.Fields is null || v.Fields.Length != count ||
            v.Fields.Any(x => x is null) || v.Created == default || v.Updated == default ||
            v.Reminder is < 0 or > 365 || v.Due is null && v.Reminder is not null ||
            data.Category == "password" && (string.IsNullOrWhiteSpace(v.Title) ||
                string.IsNullOrWhiteSpace(v.Fields[0]) || v.Fields[1].Length == 0) ||
            data.Category == "card" && (string.IsNullOrWhiteSpace(v.Title) || v.Fields[0].Count(char.IsDigit) < 12) ||
            data.Category == "note" && string.IsNullOrWhiteSpace(v.Title) && string.IsNullOrWhiteSpace(v.Fields[0])))
            throw new InvalidDataException();
    }

    private static byte[] Encode(string category, VaultValue? value, Guid[] parents, Guid operation)
    {
        if (parents.Length > 8) throw new InvalidDataException();
        var kind = value is null ? "delete" : parents.Length switch { 0 => "create", 1 => "update", _ => "resolve" };
        var data = new VaultEvent(category, kind, parents, value, operation);
        Validate(data, operation, parents);
        return JsonSerializer.SerializeToUtf8Bytes(data, VaultEventJson.Default.VaultEvent);
    }

    internal static bool ExceedsLimit(IHasID row)
    {
        if (row.Sync is not { Dirty: true } stamp) return false;
        var bytes = Encode(VaultProjection.Category(row), VaultProjection.Value(row),
            stamp.Parent is Guid id ? [id] : [], Guid.Empty);
        try { return bytes.Length > SyncEnvelope.MaxPlaintext; }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private async Task<SyncRevision?> Seal(Guid record, Guid revision, string category, VaultValue? value,
        Guid[] parents, CancellationToken ct)
    {
        Guard(ct);
        if (reserve is null) throw new UnauthorizedAccessException();
        var operation = Guid.NewGuid();
        var bytes = Encode(category, value, parents, operation);
        try
        {
            if (bytes.Length > SyncEnvelope.MaxPlaintext) return null;
            journal.RequireFresh();
            var nonce = await reserve(ct);
            Guard(ct);
            Sealed box = default;
            epoch.WithKey(key => box = SyncEnvelope.Encrypt(key,
                new(journal.Scope.Vault, record, revision, epoch.Epoch), bytes, nonce));
            return new(operation, record, revision, parents, epoch.Epoch,
                Base64Url.EncodeToString((byte[])[1, .. box.Nonce, .. box.Tag, .. box.Ciphertext]));
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private VaultEvent Open(SyncRevision r)
    {
        SyncJournal.Validate(r);
        var b = Base64Url.DecodeFromChars(r.Envelope);
        if (r.KeyEpoch != epoch.Epoch || b.Length < 30 || b[0] != 1 ||
            BinaryPrimitives.ReadUInt32BigEndian(b.AsSpan(1)) is 0 or > 256 ||
            BinaryPrimitives.ReadUInt64BigEndian(b.AsSpan(5)) is 0 or > uint.MaxValue)
            throw new InvalidDataException();
        byte[] bytes = [];
        try
        {
            epoch.WithKey(key => bytes = SyncEnvelope.Open(key,
                new(journal.Scope.Vault, r.RecordId, r.RevisionId, r.KeyEpoch), new(b[1..13], b[29..], b[13..29])));
            var data = JsonSerializer.Deserialize(bytes, VaultEventJson.Default.VaultEvent) ?? throw new InvalidDataException();
            Validate(data, r.OperationId, r.ParentRevisions);
            return data;
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private static void CheckParents(VaultValue? value, int count, bool hasLiveParent)
    {
        // A join of tombstones is final. No update, live resolution or
        // single-parent deletion can descend solely from deleted versions.
        if (count > 0 && !hasLiveParent && (value is not null || count < 2))
            throw new InvalidDataException();
    }

    private void Authenticate(SyncRevision r, Func<Guid, SyncRevision?> find)
    {
        var data = Open(r);
        bool hasLiveParent = false;
        foreach (var id in r.ParentRevisions)
        {
            var parent = Open(find(id) ?? throw new InvalidDataException());
            if (parent.Category != data.Category) throw new InvalidDataException();
            hasLiveParent |= parent.Value is not null;
        }
        CheckParents(data.Value, r.ParentRevisions.Length, hasLiveParent);
    }

    private static bool Same(VaultValue? a, VaultValue? b) =>
        a is null ? b is null : b is not null && a with { Fields = b.Fields } == b && a.Fields.SequenceEqual(b.Fields);

    private readonly Dictionary<Guid, Guid?> oversized = [];

    private async Task<int> QueueAsync(SyncExchange exchange, CancellationToken ct)
    {
        int confirmed = 0;
        long bytes = 0;
        int count = 0;
        for (int i = 0; journal.PendingCount > 0; ++i)
        {
            if (i >= 128) throw new IOException("Sync window limit reached.");
            Guard(ct);
            int sent = await exchange.FlushAsync(ct);
            if (sent == 0) throw new InvalidDataException();
            confirmed += sent;
        }
        foreach (var row in vault.Entries().Where(x => x.Sync!.Dirty))
        {
            Guard(ct);
            var stamp = row.Sync!;
            Guid? basis = stamp.Parent;
            bool sealedAlready = journal.ReadVersions(snapshot =>
            {
                if (snapshot.Find(stamp.Revision) is { } saved)
                {
                    var data = Open(saved);
                    if (!snapshot.IsLocal(saved.RevisionId) || saved.RecordId != stamp.Record ||
                        data.Category != VaultProjection.Category(row) || !Same(data.Value, VaultProjection.Value(row)))
                        throw new InvalidDataException();
                    return true;
                }
                foreach (var previous in stamp.Superseded ?? [])
                {
                    if (!snapshot.IsLocal(previous)) continue;
                    basis = previous;
                    break;
                }
                if (basis is Guid parent && (snapshot.Find(parent) is not { } prior ||
                    prior.RecordId != stamp.Record || Open(prior).Value is null)) throw new InvalidDataException();
                return false;
            });
            if (sealedAlready)
            {
                vault.MarkSealed(row, () => Guard(ct), () => { Guard(ct); journal.RequireFresh(); });
                continue;
            }
            Guid[] parents = basis is Guid id ? [id] : [];
            var revision = await Seal(stamp.Record, stamp.Revision, VaultProjection.Category(row),
                VaultProjection.Value(row), parents, ct);
            if (revision is null)
            {
                oversized.Add(stamp.Revision, basis);
                continue;
            }
            if (vault.MarkSealed(row, () =>
            {
                Guard(ct);
                journal.CommitLocal(revision, concurrentEdit: true);
            }, () => { Guard(ct); journal.RequireFresh(); }))
            {
                bytes += revision.Envelope.Length + 1024;
                if (++count == 100 || bytes >= 3 * 1024 * 1024)
                {
                    confirmed += await exchange.FlushAsync(ct);
                    count = 0;
                    bytes = 0;
                }
            }
        }
        return confirmed;
    }

    private string? Project(PendingSyncAcknowledgement pending, CancellationToken ct)
    {
        Guard(ct);
        var existing = vault.Entries().ToLookup(x => x.Sync!.Record);
        VaultProjection.Rows? rows = null;
        var point = journal.AcknowledgementPoint(pending, snapshot =>
        {
            var heads = snapshot.AllHeads().Select(x => (Revision: x, Data: Open(x))).ToList();
            var group = heads.GroupBy(x => x.Revision.RecordId).FirstOrDefault(x => x.Count() > 1);
            conflict = group is null ? null : Review(group.ToArray(), snapshot);
            rows = VaultProjection.Prepare(heads, reserve is null, existing, id =>
            {
                var revision = snapshot.Find(id) ?? throw new InvalidDataException();
                return (revision, Open(revision));
            });
        });
        vault.Apply(rows!, () => Guard(ct), reserve is null, oversized,
            replace => journal.CommitProjection(point, replace));
        Guard(ct);
        return point;
    }

    internal async Task<VaultSyncResult> RunAsync(CancellationToken ct, ReviewPlan? plan = null)
    {
        Guard(ct);
        var exchange = new SyncExchange(journal, channel, (r, find) => { Guard(ct); Authenticate(r, find); }, null)
        {
            ProjectSnapshot = Project
        };
        var local = vault.Exclusive(vault.Inventory);
        journal.ReadVersions(snapshot =>
        {
            if (snapshot.AllHeads().Any(x => x.KeyEpoch != epoch.Epoch)) throw new EpochChangedException();
            // A restored clean row is never evidence for a new journal. A
            // pending projection may legitimately be behind the current head.
            foreach (var row in local)
            {
                ct.ThrowIfCancellationRequested();
                var stamp = row.Sync ?? throw new JournalRecoveryException();
                var id = stamp.Dirty ? stamp.Parent : stamp.Revision;
                if (stamp.Dirty && snapshot.Find(stamp.Revision) is { } sealedRow)
                {
                    if (!snapshot.IsLocal(stamp.Revision) || sealedRow.RecordId != stamp.Record ||
                        sealedRow.KeyEpoch != epoch.Epoch) throw new JournalRecoveryException();
                    var sealedData = Open(sealedRow);
                    if (sealedData.Category != VaultProjection.Category(row) ||
                        !Same(sealedData.Value, VaultProjection.Value(row))) throw new JournalRecoveryException();
                }
                if (id is null) continue;
                var saved = snapshot.Find(id.Value) ?? throw new JournalRecoveryException();
                if (saved.RecordId != stamp.Record || saved.KeyEpoch != epoch.Epoch)
                    throw new JournalRecoveryException();
                var data = Open(saved);
                if (data.Category != VaultProjection.Category(row) || stamp.Dirty && data.Value is null)
                    throw new JournalRecoveryException();
            }
            return true;
        });
        if (reserve is null && plan is not null) throw new UnauthorizedAccessException();
        journal.EnterRole(viewer: reserve is null);
        oversized.Clear();
        int confirmed = reserve is null ? 0 : await QueueAsync(exchange, ct);
        if (plan is not null) await Resolve(plan, ct);
        for (int i = 0; i < 128; i++)
        {
            Guard(ct);
            var round = await exchange.RunAsync(ct, canWrite: reserve is not null);
            confirmed += round.Sent;
            if (!round.HasMore)
                return new(confirmed, journal.AppliedPages, vault.Dirty + journal.PendingCount, conflict,
                    reserve is null, oversized.Count);
        }
        throw new IOException("Sync window limit reached.");
    }

    private static ReviewSnapshot Review((SyncRevision Revision, VaultEvent Data)[] heads, SyncJournal.VersionSnapshot snapshot)
    {
        var kind = heads[0].Data.Category switch
        {
            "password" => RecordKind.Password, "card" => RecordKind.Card, "note" => RecordKind.Note,
            _ => throw new InvalidDataException()
        };
        var versions = heads.Select(x =>
        {
            var value = x.Data.Value;
            var fields = value is null ? [] : ConflictReview.Fields(kind);
            var diffs = fields.Where(f => Field(heads[0].Data.Value, f) != Field(value, f)).ToArray();
            return new RedactedVersion(x.Revision.RevisionId,
                snapshot.IsLocal(x.Revision.RevisionId) ? VersionSource.ThisDevice : VersionSource.Other, value?.Updated,
                value is null, fields, diffs);
        }).ToArray();
        return new(heads[0].Revision.RecordId, kind, versions.Select(x => x.Revision).ToArray(), versions);
    }

    private static string? Field(VaultValue? value, RecordField field) => field switch
    {
        RecordField.Title => value?.Title,
        RecordField.Login or RecordField.CardNumber or RecordField.Note => value?.Fields[0],
        RecordField.Password or RecordField.Cardholder => value?.Fields[1],
        RecordField.Website or RecordField.Expiry => value?.Fields[2],
        RecordField.SecurityCode => value?.Fields[3],
        RecordField.BankName => value?.Fields[4],
        RecordField.SecretSchedule => $"{value?.Due:yyyy-MM-dd}/{value?.Reminder}",
        _ => throw new InvalidDataException()
    };

    private async Task Resolve(ReviewPlan plan, CancellationToken ct)
    {
        var (heads, review) = journal.ReadVersions(snapshot =>
        {
            var versions = snapshot.Heads(plan.Record).Select(x => (Revision: x, Data: Open(x))).ToArray();
            if (versions.Length < 2) throw new InvalidDataException();
            return (versions, Review(versions, snapshot));
        });
        if (!ConflictReview.StillCurrent(plan, review)) throw new InvalidDataException();
        var reviewed = ConflictReview.Make(review, plan.Action, plan.Version, plan.FieldOrigins);
        VaultValue? selection;
        if (reviewed.Action == ReviewAction.MergeFields)
        {
            VaultValue Source(RecordField field) =>
                heads.Single(x => x.Revision.RevisionId == reviewed.FieldOrigins[field]).Data.Value!;
            var schedule = Source(RecordField.SecretSchedule);
            selection = new(Source(RecordField.Title).Title,
                ConflictReview.Fields(plan.Kind).Where(f => f is not (RecordField.Title or RecordField.SecretSchedule))
                    .Select(f => Field(Source(f), f)!).ToArray(),
                heads.Min(x => x.Data.Value!.Created), DateTime.UtcNow, schedule.Due, schedule.Reminder);
        }
        else selection = heads.Single(x => x.Revision.RevisionId == reviewed.Version).Data.Value;
        // Include every selected source in the first join. Its durable result
        // carries the choice forward. After a crash the remaining heads (including
        // that result) require fresh review, never a replay of a stale plan.
        var sources = reviewed.Version is Guid id ? new[] { id } : reviewed.FieldOrigins.Values.Distinct().ToArray();
        if (sources.Length is 0 or > 8 || heads.Any(x => x.Data.Category != heads[0].Data.Category))
            throw new InvalidDataException();
        var live = heads.Where(x => x.Data.Value is not null).Select(x => x.Revision.RevisionId).ToHashSet();
        var remaining = sources.Concat(reviewed.ReviewedHeads.Except(sources)).ToArray();
        int minimum = Math.Max(2, sources.Length);
        int limit = 8;
        while (remaining.Length > 1)
        {
            // Seal checks the actual UTF-8 bytes before reserving a nonce.
            // Only the first join needs all the selected sources directly.
            SyncRevision? revision = null;
            for (limit = Math.Min(limit, remaining.Length); limit >= minimum; limit--)
            {
                var parents = remaining[..limit];
                CheckParents(selection, parents.Length, parents.Any(live.Contains));
                revision = await Seal(plan.Record, Guid.NewGuid(), heads[0].Data.Category, selection, parents, ct);
                if (revision is not null) break;
            }
            if (revision is null) throw new ResolutionSizeException();
            minimum = 2;
            Guard(ct);
            journal.CommitLocal(revision, concurrentEdit: false, reviewedHeads: remaining);
            if (selection is not null) live.Add(revision.RevisionId);
            remaining = [revision.RevisionId, .. remaining.Skip(limit)];
        }
    }
}
