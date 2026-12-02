using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecurePassword;

public sealed record InternetEntryChoice(string Kind, int Id, string DisplayName);
public sealed record InternetMergeReport(int Added, int Skipped);

public sealed class InternetEntryTransfer(
    InternetTransferClient? client,
    VaultSessionService session,
    SecureRepository<PasswordEntry> passwords,
    SecureRepository<CardEntry> cards,
    SecureRepository<NoteEntry> notes)
{
    internal const int MaximumSnapshotEntries = 10_000;
    public bool IsConfigured => client is not null;

    public IReadOnlyList<InternetEntryChoice> ListEntries()
    {
        RequireUnlocked();
        return passwords.getAll().Select(p => new InternetEntryChoice("password", p.Id, $"Пароль: {p.Title}"))
            .Concat(cards.getAll().Select(c => new InternetEntryChoice("card", c.Id, $"Карта: {c.Title}")))
            .Concat(notes.getAll().Select(n => new InternetEntryChoice("note", n.Id, $"Заметка: {n.Title}")))
            .OrderBy(x => x.DisplayName, StringComparer.CurrentCultureIgnoreCase).ToArray();
    }

    public async Task<string> SendAsync(InternetEntryChoice choice, CancellationToken token)
    {
        RequireUnlocked();
        token.ThrowIfCancellationRequested();
        // References borrowed from the unlocked live repository. DTO excludes all key material.
        TransferEntry entry = choice.Kind switch
        {
            "password" when passwords.GetItemById(choice.Id) is { } p => From(p),
            "card" when cards.GetItemById(choice.Id) is { } c => From(c),
            "note" when notes.GetItemById(choice.Id) is { } n => From(n),
            _ => throw new InvalidDataException("The selected entry no longer exists.")
        };
        Validate(entry);
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(entry, InternetTransferJson.Default.TransferEntry);
        try { return await RequireClient().UploadAsync(json, token); }
        finally { CryptographicOperations.ZeroMemory(json); }
    }

    public async Task<string> SendAllAsync(CancellationToken token)
    {
        RequireUnlocked();
        token.ThrowIfCancellationRequested();
        var entries = new List<TransferEntry>();
        long estimatedBytes = 32;
        var source = passwords.getAll().Select(item => WithTimes(From(item), item.CreatedAt, item.UpdatedAt))
            .Concat(cards.getAll().Select(item => WithTimes(From(item), item.CreatedAt, item.UpdatedAt)))
            .Concat(notes.getAll().Select(item => WithTimes(From(item), item.CreatedAt, item.UpdatedAt)));
        foreach (var entry in source)
        {
            token.ThrowIfCancellationRequested();
            Validate(entry, snapshot: true);
            // Bound before allocating the serialized snapshot, with room for its fixed metadata and dates.
            estimatedBytes += 224 + entry.Fields.Sum(b => b is null ? 4 : 4L * ((b.Length + 2L) / 3) + 2);
            if (entries.Count == MaximumSnapshotEntries || estimatedBytes > InternetTransferClient.MaximumSnapshotBytes)
                throw new InvalidDataException("Vault snapshot exceeds the transfer limit.");
            entries.Add(entry);
        }
        if (entries.Count == 0)
            throw new InvalidDataException("There are no records to sync.");

        byte[] json = JsonSerializer.SerializeToUtf8Bytes(
            new(2, entries.ToArray()), InternetTransferJson.Default.TransferSnapshot);
        try { return await RequireClient().UploadSnapshotAsync(json, token); }
        finally { CryptographicOperations.ZeroMemory(json); }
    }

    private static TransferEntry WithTimes(TransferEntry e, DateTime created, DateTime updated) =>
        e with { Created = created, Updated = updated };
    private static TransferEntry From(PasswordEntry p) =>
        new(1, "password", [p.TitleBytes, p.LoginBytes, p.PasswordBytes, p.ServiceNameBytes]);
    private static TransferEntry From(CardEntry c) =>
        new(1, "card", [c.TitleBytes, c.CardNumberBytes, c.CardHolderBytes, c.ExpiryDateBytes, c.CvvBytes, c.BankNameBytes]);
    private static TransferEntry From(NoteEntry n) => new(1, "note", [n.TitleBytes, n.ContentBytes]);

    public async Task<PendingInternetEntry> ReceiveAsync(string code, CancellationToken token)
    {
        RequireUnlocked();
        byte[] json = await RequireClient().ClaimAsync(code, token);
        TransferEntry? entry = null;
        TransferSnapshot? snapshot = null;
        try
        {
            token.ThrowIfCancellationRequested();
            RequireUnlocked();
            if (InternetTransferClient.IsSnapshotCode(code))
            {
                snapshot = JsonSerializer.Deserialize(json, InternetTransferJson.Default.TransferSnapshot);
                if (snapshot is not { Version: 2, Entries.Length: > 0 and <= MaximumSnapshotEntries })
                    throw new InvalidDataException("Unsupported snapshot.");
                foreach (var candidate in snapshot.Entries)
                {
                    token.ThrowIfCancellationRequested();
                    if (candidate is null)
                        throw new InvalidDataException("Missing snapshot entry.");
                    Validate(candidate, snapshot: true);
                }
                var merged = new PendingInternetEntry(this, snapshot.Entries);
                snapshot = null;
                return merged;
            }
            entry = JsonSerializer.Deserialize(json, InternetTransferJson.Default.TransferEntry)
                ?? throw new InvalidDataException("Missing entry.");
            Validate(entry);
            var pending = new PendingInternetEntry(this, entry);
            entry = null;
            return pending;
        }
        finally
        {
            entry?.Clear();
            if (snapshot?.Entries is { } rejected)
                foreach (var candidate in rejected) candidate?.Clear();
            CryptographicOperations.ZeroMemory(json);
        }
    }

    private static void Validate(TransferEntry e, bool snapshot = false)
    {
        int count = e.Kind switch { "password" => 4, "card" => 6, "note" => 2, _ => 0 };
        if (e.Version != 1 || count == 0 || e.Fields is null || e.Fields.Length != count ||
            e.Fields.Sum(b => b?.LongLength ?? 0) >
                (snapshot ? InternetTransferClient.MaximumSnapshotBytes : 180 * 1024) ||
            (!snapshot && e.Fields[0] is not { Length: > 0 and <= 1024 }))
            throw new InvalidDataException("Unsupported entry format.");
        var utf8 = new UTF8Encoding(false, true);
        foreach (var b in e.Fields)
            if (b is not null) _ = utf8.GetCharCount(b);
    }

    private void Store(TransferEntry entry)
    {
        RequireUnlocked();
        byte[]?[] f = entry.Fields.Select(b => b?.ToArray()).ToArray();
        try
        {
            switch (entry.Kind)
            {
                case "password":
                    Insert(passwords, new PasswordEntry {TitleBytes=f[0], LoginBytes=f[1], PasswordBytes=f[2], ServiceNameBytes=f[3]});
                    break;
                case "card":
                    Insert(cards, new CardEntry {TitleBytes=f[0], CardNumberBytes=f[1], CardHolderBytes=f[2], ExpiryDateBytes=f[3], CvvBytes=f[4], BankNameBytes=f[5]});
                    break;
                case "note":
                    Insert(notes, new NoteEntry {TitleBytes=f[0], ContentBytes=f[1]});
                    break;
            }
        }
        catch
        {
            foreach (var b in f) if (b is not null) CryptographicOperations.ZeroMemory(b);
            throw;
        }
    }

    private InternetMergeReport Merge(TransferEntry[] incoming)
    {
        // ConfirmImport runs synchronously on the UI thread; other repository editors cannot interleave.
        RequireUnlocked();
        var encrypted = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        int added = 0;
        added += Stage("passwords.dat", "password", passwords, From, e => new PasswordEntry
        {
            TitleBytes = e.Fields[0], LoginBytes = e.Fields[1], PasswordBytes = e.Fields[2],
            ServiceNameBytes = e.Fields[3],
            CreatedAt = e.Created ?? DateTime.UtcNow, UpdatedAt = e.Updated ?? DateTime.UtcNow
        });
        added += Stage("cards.dat", "card", cards, From, e => new CardEntry
        {
            TitleBytes = e.Fields[0], CardNumberBytes = e.Fields[1], CardHolderBytes = e.Fields[2],
            ExpiryDateBytes = e.Fields[3], CvvBytes = e.Fields[4], BankNameBytes = e.Fields[5],
            CreatedAt = e.Created ?? DateTime.UtcNow, UpdatedAt = e.Updated ?? DateTime.UtcNow
        });
        added += Stage("notes.dat", "note", notes, From, e => new NoteEntry
        {
            TitleBytes = e.Fields[0], ContentBytes = e.Fields[1],
            CreatedAt = e.Created ?? DateTime.UtcNow, UpdatedAt = e.Updated ?? DateTime.UtcNow
        });
        if (added == 0)
            return new(0, incoming.Length);

        RequireUnlocked();
        var transaction = new VaultImportTransaction();
        transaction.PrepareDataMerge(encrypted);
        try
        {
            RequireUnlocked();
        }
        catch
        {
            transaction.DiscardPreparedDataMerge();
            throw;
        }

        try
        {
            transaction.Commit();
        }
        catch (Exception commitError)
        {
            try { transaction.Rollback(); }
            catch (Exception rollbackError)
            {
                VaultImportTransaction.RequireRecoveryBeforeUnlock();
                session.Lock();
                throw new AggregateException("Vault must recover before unlocking.", commitError, rollbackError);
            }
            throw;
        }

        if (encrypted.ContainsKey("passwords.dat")) passwords.InvalidateAfterExternalCommit();
        if (encrypted.ContainsKey("cards.dat")) cards.InvalidateAfterExternalCommit();
        if (encrypted.ContainsKey("notes.dat")) notes.InvalidateAfterExternalCommit();
        return new(added, incoming.Length - added);

        int Stage<T>(string file, string kind, SecureRepository<T> repository,
            Func<T, TransferEntry> from, Func<TransferEntry, T> make) where T : IHasID
        {
            var received = incoming.Where(e => e.Kind == kind).ToArray();
            if (received.Length == 0)
                return 0;
            var old = repository.getAll().ToArray();
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var contents = old.Select(e => ContentFingerprint(from(e), hash)).ToHashSet(StringComparer.Ordinal);
            int nextId = old.Select(e => e.Id).DefaultIfEmpty(0).Max();
            var additions = new List<T>();
            foreach (var e in received)
            {
                if (!contents.Add(ContentFingerprint(e, hash)))
                    continue;
                // Local keys and record IDs are never copied. Different content is preserved side by side.
                T candidate = make(e);
                candidate.Id = checked(++nextId);
                additions.Add(candidate);
            }

            if (additions.Count != 0)
                encrypted.Add(file, repository.BuildEncryptedAppend(file, additions));
            return additions.Count;
        }
    }

    private static string ContentFingerprint(TransferEntry entry, IncrementalHash hash)
    {
        Span<byte> length = stackalloc byte[sizeof(int)];
        Span<byte> digest = stackalloc byte[32];
        foreach (var value in entry.Fields)
        {
            BinaryPrimitives.WriteInt32LittleEndian(length, value?.Length ?? 0);
            hash.AppendData(length);
            if (value is not null)
                hash.AppendData(value);
        }
        if (!hash.TryGetHashAndReset(digest, out _))
            throw new CryptographicException("Could not compare entry contents.");
        return Convert.ToHexString(digest);
    }

    private static void Insert<T>(SecureRepository<T> repo, T entry) where T : IHasID
    {
        entry.Id = checked(repo.getAll().Select(x => x.Id).DefaultIfEmpty(0).Max() + 1);
        repo.Add(entry);
        try { repo.Save(); }
        catch { repo.Remove(entry.Id); throw; }
    }

    private InternetTransferClient RequireClient() => client ?? throw new InvalidOperationException("Relay is not configured.");
    private void RequireUnlocked()
    {
        if (!session.IsAuthenticated) throw new InvalidOperationException("Vault is locked.");
    }

    public sealed class PendingInternetEntry : IDisposable
    {
        private readonly InternetEntryTransfer _owner;
        private TransferEntry? _entry;
        private TransferEntry[]? _entries;

        internal PendingInternetEntry(InternetEntryTransfer owner, TransferEntry entry) => (_owner, _entry) = (owner, entry);

        internal PendingInternetEntry(InternetEntryTransfer owner, TransferEntry[] entries) => (_owner, _entries) = (owner, entries);

        public bool IsSnapshot => _entries is not null;
        public string Label => _entries is { } snapshot
            ? $"Записей к проверке: {snapshot.Length}. Паролей: {snapshot.Count(x => x.Kind == "password")}; " +
              $"карт: {snapshot.Count(x => x.Kind == "card")}; заметок: {snapshot.Count(x => x.Kind == "note")}."
            : _entry is { } entry
            ? $"{LabelFor(entry.Kind)}: {Encoding.UTF8.GetString(entry.Fields[0]!)}"
            : "";

        private static string LabelFor(string kind) => kind switch
        {
            "password" => "Пароль", "card" => "Карта", _ => "Заметка"
        };

        public InternetMergeReport Commit()
        {
            InternetMergeReport result;
            if (_entries is { } snapshot)
                result = _owner.Merge(snapshot);
            else
            {
                _owner.Store(_entry ?? throw new InvalidOperationException("Transfer was cleared."));
                result = new(1, 0);
            }
            Dispose();
            return result;
        }

        public void Dispose()
        {
            _entry?.Clear();
            _entry = null;
            if (_entries is { } snapshot)
                foreach (var item in snapshot) item.Clear();
            _entries = null;
        }
    }
}

internal sealed record TransferEntry(int Version, string Kind, byte[]?[] Fields)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTime? Created { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTime? Updated { get; init; }
    public void Clear()
    {
        if (Fields is not null)
            foreach (var b in Fields) if (b is not null) CryptographicOperations.ZeroMemory(b);
    }
}

internal sealed record TransferSnapshot(int Version, TransferEntry[] Entries);

internal sealed record TransferUpload(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("claimHash")] string ClaimHash,
    [property: JsonPropertyName("envelope")] string Envelope);

[JsonSerializable(typeof(TransferEntry))]
[JsonSerializable(typeof(TransferUpload))]
[JsonSerializable(typeof(TransferSnapshot))]
internal partial class InternetTransferJson : JsonSerializerContext;
