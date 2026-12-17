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

internal sealed class VaultProjection(SecureRepository<PasswordEntry> passwords,
    SecureRepository<CardEntry> cards, SecureRepository<NoteEntry> notes)
{
    internal IEnumerable<IHasID> Entries() =>
        passwords.Tracked().Cast<IHasID>().Concat(cards.Tracked()).Concat(notes.Tracked());

    internal int Dirty => Entries().Count(x => x.Sync!.Dirty);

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

    internal void Apply(List<(SyncRevision Revision, VaultEvent Data)> heads, Action guard)
    {
        var existing = Entries().ToDictionary(x => x.Sync!.Record);
        List<PasswordEntry> p = [];
        List<CardEntry> c = [];
        List<NoteEntry> n = [];
        foreach (var group in heads.GroupBy(x => x.Revision.RecordId))
        {
            var (revision, data) = group.First();
            if (group.Any(x => x.Data.Category != data.Category) ||
                existing.TryGetValue(group.Key, out var item) && Category(item) != data.Category)
                throw new InvalidDataException();
            // The journal is the durable conflict projection. Until explicit
            // review keep the displayed local version, never pick a winner.
            if (group.Count() > 1) continue;
            var value = data.Value;
            var stamp = new VaultRevision(group.Key, revision.RevisionId, null, value is null, false);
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
        if (!passwords.ApplyProjection(p, guard) || !cards.ApplyProjection(c, guard) || !notes.ApplyProjection(n, guard))
            throw new IOException("An edit arrived during projection.");
    }
}

internal sealed record VaultSyncResult(int Confirmed, long Applied, int Pending, ReviewSnapshot? Review);

// One invocation owns one freshly authenticated scope/epoch, never a cached login.
internal sealed class VaultSync(SyncJournal journal, ISyncChannel channel, VaultProjection vault,
    ActiveSyncEpoch epoch, Func<CancellationToken, Task<byte[]>>? reserve, Action requireCurrent)
{
    private readonly Dictionary<Guid, VaultEvent> page = [];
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

    private async Task<SyncRevision> Seal(Guid record, Guid revision, string category, VaultValue? value,
        Guid[] parents, CancellationToken ct)
    {
        Guard(ct);
        if (reserve is null) throw new UnauthorizedAccessException();
        var operation = Guid.NewGuid();
        var kind = value is null ? "delete" : parents.Length switch { 0 => "create", 1 => "update", _ => "resolve" };
        var data = new VaultEvent(category, kind, parents, value, operation);
        Validate(data, operation, parents);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(data, VaultEventJson.Default.VaultEvent);
        try
        {
            if (bytes.Length > SyncEnvelope.MaxPlaintext) throw new InvalidDataException();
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

    private void Authenticate(SyncRevision r)
    {
        var data = Open(r);
        bool hasLiveParent = false;
        foreach (var id in r.ParentRevisions)
        {
            var parent = page.TryGetValue(id, out var known) ? known :
                Open(journal.Find(id) ?? throw new InvalidDataException());
            if (parent.Category != data.Category) throw new InvalidDataException();
            hasLiveParent |= parent.Value is not null;
        }
        if (r.ParentRevisions.Length > 0 && !hasLiveParent) throw new InvalidDataException();
        page[r.RevisionId] = data;
    }

    private static bool Same(VaultValue? a, VaultValue? b) =>
        a is null ? b is null : b is not null && a with { Fields = b.Fields } == b && a.Fields.SequenceEqual(b.Fields);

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
            if (journal.Find(stamp.Revision) is { } saved)
            {
                var data = Open(saved);
                if (!journal.IsLocal(saved.RevisionId) || saved.RecordId != stamp.Record ||
                    data.Category != VaultProjection.Category(row) || !Same(data.Value, VaultProjection.Value(row))) throw new InvalidDataException();
                vault.MarkSealed(row, () => Guard(ct), () => Guard(ct));
                continue;
            }
            Guid? basis = stamp.Parent;
            foreach (var previous in stamp.Superseded ?? [])
            {
                if (!journal.IsLocal(previous)) continue;
                basis = previous;
                break;
            }
            Guid[] parents = basis is Guid id ? [id] : [];
            if (basis is Guid parent && (journal.Find(parent) is not { } prior ||
                prior.RecordId != stamp.Record || Open(prior).Value is null)) throw new InvalidDataException();
            var revision = await Seal(stamp.Record, stamp.Revision, VaultProjection.Category(row),
                VaultProjection.Value(row), parents, ct);
            if (vault.MarkSealed(row, () =>
            {
                Guard(ct);
                journal.CommitLocal(revision, concurrentEdit: true);
            }, () => Guard(ct)))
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

    private Task Project(CancellationToken ct)
    {
        Guard(ct);
        page.Clear();
        var heads = journal.AllHeads().Select(x => (Revision: x, Data: Open(x))).ToList();
        vault.Apply(heads, () => Guard(ct));
        var group = heads.GroupBy(x => x.Revision.RecordId).FirstOrDefault(x => x.Count() > 1);
        conflict = group is null ? null : Review(group.ToArray());
        Guard(ct);
        return Task.CompletedTask;
    }

    internal async Task<VaultSyncResult> RunAsync(CancellationToken ct, ReviewPlan? plan = null)
    {
        Guard(ct);
        var exchange = new SyncExchange(journal, channel, r => { Guard(ct); Authenticate(r); }, Project);
        if (journal.AllHeads().Any(x => x.KeyEpoch != epoch.Epoch)) throw new EpochChangedException();
        if (reserve is null && (journal.PendingCount != 0 || vault.Dirty != 0)) throw new UnauthorizedAccessException();
        int confirmed = reserve is null ? 0 : await QueueAsync(exchange, ct);
        if (plan is not null) await Resolve(plan, ct);
        for (int i = 0; i < 128; i++)
        {
            Guard(ct);
            var round = await exchange.RunAsync(ct);
            confirmed += round.Sent;
            if (!round.HasMore)
                return new(confirmed, journal.AppliedPages, vault.Dirty + journal.PendingCount, conflict);
        }
        throw new IOException("Sync window limit reached.");
    }

    private ReviewSnapshot Review((SyncRevision Revision, VaultEvent Data)[] heads)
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
                journal.IsLocal(x.Revision.RevisionId) ? VersionSource.ThisDevice : VersionSource.Other, value?.Updated,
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
        var heads = journal.ReadHeads(plan.Record).Select(x => (Revision: x, Data: Open(x))).ToArray();
        if (heads.Length < 2 || !ConflictReview.StillCurrent(plan, Review(heads))) throw new InvalidDataException();
        var reviewed = ConflictReview.Make(Review(heads), plan.Action, plan.Version, plan.FieldOrigins);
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
        var revision = await Seal(plan.Record, Guid.NewGuid(), heads[0].Data.Category, selection,
            reviewed.ReviewedHeads.ToArray(), ct);
        Guard(ct);
        journal.CommitLocal(revision);
    }
}
