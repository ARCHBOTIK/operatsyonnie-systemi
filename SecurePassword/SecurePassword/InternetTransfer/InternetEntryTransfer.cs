using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecurePassword;

public sealed record InternetEntryChoice(string Kind, int Id, string DisplayName);

public sealed class InternetEntryTransfer(
    InternetTransferClient? client,
    VaultSessionService session,
    SecureRepository<PasswordEntry> passwords,
    SecureRepository<CardEntry> cards,
    SecureRepository<NoteEntry> notes)
{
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
        // These byte arrays belong to the live repository. Do not copy keys or serialize full entry models.
        TransferEntry entry = choice.Kind switch
        {
            "password" when passwords.GetItemById(choice.Id) is { } p =>
                new(1, "password", [p.TitleBytes, p.LoginBytes, p.PasswordBytes, p.ServiceNameBytes]),
            "card" when cards.GetItemById(choice.Id) is { } c =>
                new(1, "card", [c.TitleBytes, c.CardNumberBytes, c.CardHolderBytes, c.ExpiryDateBytes, c.CvvBytes, c.BankNameBytes]),
            "note" when notes.GetItemById(choice.Id) is { } n => new(1, "note", [n.TitleBytes, n.ContentBytes]),
            _ => throw new InvalidDataException("The selected entry no longer exists.")
        };
        Validate(entry);
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(entry, InternetTransferJson.Default.TransferEntry);
        try { return await RequireClient().UploadAsync(json, token); }
        finally { CryptographicOperations.ZeroMemory(json); }
    }

    public async Task<PendingInternetEntry> ReceiveAsync(string code, CancellationToken token)
    {
        RequireUnlocked();
        byte[] json = await RequireClient().ClaimAsync(code, token);
        TransferEntry? entry = null;
        try
        {
            token.ThrowIfCancellationRequested();
            RequireUnlocked();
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
            CryptographicOperations.ZeroMemory(json);
        }
    }

    private static void Validate(TransferEntry e)
    {
        int count = e.Kind switch { "password" => 4, "card" => 6, "note" => 2, _ => 0 };
        if (e.Version != 1 || count == 0 || e.Fields is null || e.Fields.Length != count ||
            e.Fields.Sum(b => b?.LongLength ?? 0) > 180 * 1024 ||
            e.Fields[0] is not { Length: > 0 and <= 1024 })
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

        internal PendingInternetEntry(InternetEntryTransfer owner, TransferEntry entry) => (_owner, _entry) = (owner, entry);

        public string Label => _entry is { } entry
            ? $"{LabelFor(entry.Kind)}: {Encoding.UTF8.GetString(entry.Fields[0]!)}"
            : "";

        private static string LabelFor(string kind) => kind switch
        {
            "password" => "Пароль", "card" => "Карта", _ => "Заметка"
        };

        public void Commit()
        {
            var entry = _entry ?? throw new InvalidOperationException("Transfer was cleared.");
            _owner.Store(entry);
            Dispose();
        }

        public void Dispose()
        {
            _entry?.Clear();
            _entry = null;
        }
    }
}

internal sealed record TransferEntry(int Version, string Kind, byte[]?[] Fields)
{
    public void Clear()
    {
        if (Fields is not null)
            foreach (var b in Fields) if (b is not null) CryptographicOperations.ZeroMemory(b);
    }
}

internal sealed record TransferUpload(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("claimHash")] string ClaimHash,
    [property: JsonPropertyName("envelope")] string Envelope);

[JsonSerializable(typeof(TransferEntry))]
[JsonSerializable(typeof(TransferUpload))]
internal partial class InternetTransferJson : JsonSerializerContext;
