using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecurePassword;

string root = Path.Combine(Path.GetTempPath(), "secure-password-transfer-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);
try
{
    var stub = new MemoryRelay();
    using var http = new HttpClient(stub);
    var client = new InternetTransferClient(http, new Uri("https://relay.example.test/"));
    using var realHttp = args.Length == 0 ? null : new HttpClient(new HttpClientHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        // Test harness only: require the exact out-of-band certificate hash for the local fixture.
        ServerCertificateCustomValidationCallback = (_, certificate, _, _) =>
            certificate?.GetCertHashString(HashAlgorithmName.SHA256) == args[1]
    });
    var route = realHttp is null ? client : new InternetTransferClient(realHttp, new Uri(args[0]));

    var origin = new TestVault(Path.Combine(root, "origin"), route, "sender-only master test");
    var destination = new TestVault(Path.Combine(root, "destination"), route, "receiver-only master test");
    origin.Notes.Add(new NoteEntry { Id = 91, Title = "Transfer test title", Content = "sensitive synthetic value" });
    origin.Notes.Save();
    destination.Notes.Add(new NoteEntry { Id = 1, Title = "Keep this", Content = "existing value" });
    destination.Notes.Save();
    var choice = origin.Transfer.ListEntries().Single();
    string code = await origin.Transfer.SendAsync(choice, default);
    Check(InternetTransferClient.IsTransferCode(code), "transfer-code version and high-entropy fields");
    if (args.Length == 0)
    {
        string upload = stub.LastBody!;
        Check(!upload.Contains(code.Split('.')[2]) && !upload.Contains(code.Split('.')[3]) &&
            !upload.Contains("sensitive synthetic value") && !upload.Contains("sender-only"), "relay does not get claim token, key or plaintext on upload");
        string wrong = code[..37] + new string('0',64) + code[101..];
        await Throws<HttpRequestException>(() => destination.Transfer.ReceiveAsync(wrong, default), "wrong claim leaves the original retrievable");
    }
    using var received = await destination.Transfer.ReceiveAsync(code, default);
    Check(received.Label == "Заметка: Transfer test title" && destination.Notes.getAll().Count() == 1, "preview does not mutate receiver vault");
    received.Commit();
    Check(destination.Notes.getAll().Count() == 2 && destination.Notes.GetItemById(2)?.Content == "sensitive synthetic value", "append under receiver key, no sender master");
    var reloaded = new SecureRepository<NoteEntry>(Path.Combine(root, "destination", "notes.dat"), destination.Keys);
    Check(reloaded.GetItemById(1)?.Content == "existing value" && reloaded.GetItemById(2)?.Content == "sensitive synthetic value", "existing data retained on disk");
    await Throws<HttpRequestException>(() => destination.Transfer.ReceiveAsync(code, default), "replay denied");

    string discard = await origin.Transfer.SendAsync(choice, default);
    using (var pending = await destination.Transfer.ReceiveAsync(discard, default)) { }
    Check(destination.Notes.getAll().Count() == 2, "reject leaves the vault unchanged");

    string failSave = await origin.Transfer.SendAsync(choice, default);
    using (var pending = await destination.Transfer.ReceiveAsync(failSave, default))
    {
        FileWorker.TestingFailPointHook = (_, stage) => { if (stage == AtomicWriteStage.BeforeCommit) throw new IOException(); };
        try { await Throws<IOException>(() => { pending.Commit(); return Task.CompletedTask; }, "failed write rolls back"); }
        finally { FileWorker.TestingFailPointHook = null; }
    }
    Check(destination.Notes.getAll().Count() == 2 && reloaded.GetItemById(3) is null, "failed import leaves no new item");

    string lockCode = await origin.Transfer.SendAsync(choice, default);
    using (var pending = await destination.Transfer.ReceiveAsync(lockCode, default))
    {
        destination.Session.Lock();
        await Throws<InvalidOperationException>(() => { pending.Commit(); return Task.CompletedTask; }, "cannot commit after recipient locks");
    }
    origin.Session.Lock();
    await Throws<InvalidOperationException>(() => origin.Transfer.SendAsync(choice, default), "cannot send after sender locks");

    origin.Session.MarkAuthenticated();
    destination.Session.MarkAuthenticated();
    string destinationRoot = Path.Combine(root, "destination");
    FileWorker.TestingAppDataDirectory = destinationRoot;
    try
    {
        var date = new DateTime(2020, 5, 6, 12, 0, 0, DateTimeKind.Utc);
        origin.Passwords.Add(new PasswordEntry { Id = 812, Title = "Shared title", Login = "sample", Password = "changed", CreatedAt = date });
        origin.Passwords.Save();
        origin.Cards.Add(new CardEntry { Id = 381, Title = "Fixture", CardHolder = "Synthetic user", CardNumber = "1234" });
        origin.Cards.Save();
        origin.Notes.Add(new NoteEntry { Id = 92, Title = "Large note", Content = new string('x', 350_000) });
        origin.Notes.Save();
        destination.Passwords.Add(new PasswordEntry { Id = 1, Title = "Shared title", Login = "sample", Password = "previous" });
        destination.Passwords.Save();

        byte[] keyBefore = File.ReadAllBytes(Path.Combine(destinationRoot, "keys.dat"));
        string snapshot = await origin.Transfer.SendAllAsync(default);
        Check(snapshot.StartsWith("sp2.", StringComparison.Ordinal), "full sync invites are versioned separately from legacy single-entry invites");
        if (args.Length == 0)
        {
            string upload = stub.LastBody!;
            Check(!upload.Contains(snapshot.Split('.')[2]) && !upload.Contains(snapshot.Split('.')[3]) &&
                  !upload.Contains("Synthetic user") && !upload.Contains("sender-only"), "all-record upload contains only encrypted data and a claim hash");
        }
        using (var pending = await destination.Transfer.ReceiveAsync(snapshot, default))
        {
            Check(pending.IsSnapshot && pending.Label.Contains("Паролей: 1") && pending.Label.Contains("карт: 1") &&
                  pending.Label.Contains("заметок: 2") && destination.Cards.getAll().Count() == 0,
                  "all three entry categories previewed without modification");
            Check(pending.Commit() == new InternetMergeReport(3, 1), "merge adds new contents and skips an identical local note");
        }

        Check(destination.Passwords.GetItemById(1)?.Password == "previous" &&
              destination.Passwords.GetItemById(2)?.Password == "changed" &&
              destination.Passwords.GetItemById(2)?.CreatedAt == date &&
              destination.Cards.GetItemById(1)?.CardHolder == "Synthetic user" &&
              destination.Notes.GetItemById(3)?.Content.Length == 350_000,
              "password conflict preserved, cards and large notes imported, with original timestamps");
        Check(File.ReadAllBytes(Path.Combine(destinationRoot, "keys.dat")).SequenceEqual(keyBefore),
              "receiver master and key file remain unchanged");

        using (var repeated = await destination.Transfer.ReceiveAsync(await origin.Transfer.SendAllAsync(default), default))
            Check(repeated.Commit() == new InternetMergeReport(0, 4), "repeated full sync is idempotent");
        await Throws<HttpRequestException>(() => destination.Transfer.ReceiveAsync(snapshot, default), "full sync code cannot be replayed");

        // Ensure all files would have changed, then fail after the second replacement.
        origin.Passwords.Add(new PasswordEntry { Id = 813, Title = "Rollback password", Password = "fixture" });
        origin.Cards.Add(new CardEntry { Id = 382, Title = "Rollback card" });
        origin.Notes.Add(new NoteEntry { Id = 93, Title = "Rollback note", Content = "fixture" });
        var names = VaultImportTransaction.DataFiles;
        var before = names.ToDictionary(x => x, x => File.ReadAllBytes(Path.Combine(destinationRoot, x)));
        using (var pending = await destination.Transfer.ReceiveAsync(await origin.Transfer.SendAllAsync(default), default))
        {
            int replaced = 0;
            VaultImportTransaction.TestingFailPointHook = (_, point, _) =>
            {
                if (point == TransactionFailPoint.AfterFileReplaced && ++replaced == 2) throw new IOException("fixture");
            };
            try { await Throws<IOException>(() => { pending.Commit(); return Task.CompletedTask; }, "failure inside multi-file commit causes rollback"); }
            finally { VaultImportTransaction.TestingFailPointHook = null; }
        }
        Check(names.All(x => File.ReadAllBytes(Path.Combine(destinationRoot, x)).SequenceEqual(before[x])) &&
              destination.Passwords.getAll().Count() == 2 && destination.Cards.getAll().Count() == 1 &&
              destination.Notes.getAll().Count() == 3 && !Directory.EnumerateDirectories(destinationRoot, ".vault-import-*").Any(),
              "failed bulk import leaves all vault data files and live caches unchanged");

        using (var interrupted = await destination.Transfer.ReceiveAsync(await origin.Transfer.SendAllAsync(default), default))
        {
            VaultImportTransaction.TestingFailPointHook = (_, point, name) =>
            {
                if (point != TransactionFailPoint.AfterFileReplaced || name != "cards.dat") return;
                FileWorker.TestingFailPointHook = (_, stage) =>
                {
                    if (stage == AtomicWriteStage.BeforeCommit) throw new IOException("defer rollback to next unlock");
                };
                throw new IOException("abort commit");
            };
            try { await Throws<AggregateException>(() => { interrupted.Commit(); return Task.CompletedTask; }, "failed immediate rollback locks vault"); }
            finally { FileWorker.TestingFailPointHook = null; VaultImportTransaction.TestingFailPointHook = null; }
        }
        Check(!destination.Session.IsAuthenticated && Directory.EnumerateDirectories(destinationRoot, ".vault-import-*").Any(), "crash-recovery journal is retained");
        destination.Keys.ClearLoadedKey();
        destination.Keys.LoadKeyFile("receiver-only master test");
        destination.Session.MarkAuthenticated();
        Check(names.All(x => File.ReadAllBytes(Path.Combine(destinationRoot, x)).SequenceEqual(before[x])) &&
              !Directory.EnumerateDirectories(destinationRoot, ".vault-import-*").Any(),
              "next unlock recovers the complete original vault before reading data");
    }
    finally { FileWorker.TestingAppDataDirectory = null; }

    if (args.Length == 0)
    {
        string tamper = await client.UploadAsync(Encoding.UTF8.GetBytes("synthetic"), default);
        stub.Tamper = true;
        await Throws<CryptographicException>(() => client.ClaimAsync(tamper, default), "authenticated encryption rejects relay tampering");
        stub.Tamper = false;
        string original = await client.UploadAsync(Encoding.UTF8.GetBytes("synthetic"), default);
        string other = await client.UploadAsync(Encoding.UTF8.GetBytes("another"), default);
        stub.Substitute(original.Split('.')[1], other.Split('.')[1]);
        await Throws<CryptographicException>(() => client.ClaimAsync(other[..102] + original[102..], default), "ciphertext bound to transfer ID even with original key");
        await Throws<FormatException>(() => client.ClaimAsync("https://untrusted.invalid", default), "transfer code cannot change endpoint");
        string oversized = await client.UploadAsync(Encoding.UTF8.GetBytes("synthetic"), default);
        stub.Oversize = true;
        await Throws<InvalidDataException>(() => client.ClaimAsync(oversized, default), "unbounded response rejected");
    }
}
finally { Directory.Delete(root, true); }

static void Check(bool success, string scenario)
{
    if (!success) throw new Exception(scenario);
    Console.WriteLine("PASS " + scenario);
}

static async Task Throws<T>(Func<Task> run, string scenario) where T : Exception
{
    try { await run(); }
    catch (T) { Check(true, scenario); return; }
    throw new Exception(scenario);
}

sealed class TestVault
{
    public TestVault(string root, InternetTransferClient client, string master)
    {
        Directory.CreateDirectory(root);
        Keys = new keyManager(Path.Combine(root, "keys.dat"));
        Keys.CreateKeyFile(master);
        Session.MarkAuthenticated();
        Notes = new SecureRepository<NoteEntry>(Path.Combine(root, "notes.dat"), Keys);
        Passwords = new SecureRepository<PasswordEntry>(Path.Combine(root, "passwords.dat"), Keys);
        Cards = new SecureRepository<CardEntry>(Path.Combine(root, "cards.dat"), Keys);
        Transfer = new InternetEntryTransfer(client, Session, Passwords, Cards, Notes);
    }
    public keyManager Keys { get; }
    public VaultSessionService Session { get; } = new();
    public SecureRepository<NoteEntry> Notes { get; }
    public SecureRepository<PasswordEntry> Passwords { get; }
    public SecureRepository<CardEntry> Cards { get; }
    public InternetEntryTransfer Transfer { get; }
}

sealed class MemoryRelay : HttpMessageHandler
{
    private readonly Dictionary<string, (string Hash, byte[] Envelope)> _entries = new();
    public bool Tamper { get; set; }
    public bool Oversize { get; set; }
    public string? LastBody { get; private set; }

    public void Substitute(string source, string destination) =>
        _entries[destination] = (_entries[destination].Hash, _entries[source].Envelope);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
    {
        if (request.RequestUri!.AbsolutePath == "/api/v1/transfers")
        {
            LastBody = await request.Content!.ReadAsStringAsync(token);
            using JsonDocument doc = JsonDocument.Parse(LastBody);
            var payload = doc.RootElement;
            _entries.Add(payload.GetProperty("id").GetString()!,
                (payload.GetProperty("claimHash").GetString()!, payload.GetProperty("envelope").GetBytesFromBase64()));
            return new(HttpStatusCode.Created);
        }
        string id = request.RequestUri.AbsolutePath.Split('/')[4];
        string hash = Convert.ToHexStringLower(SHA256.HashData(Convert.FromHexString(request.Headers.Authorization!.Parameter!)));
        if (!_entries.TryGetValue(id, out var item) || hash != item.Hash)
            return new(HttpStatusCode.NotFound);
        _entries.Remove(id);
        if (Tamper) item.Envelope[^1] ^= 0x80;
        return new(HttpStatusCode.OK)
        {
            Content = new StringContent(Oversize ? new string('x', 500_000) :
                JsonSerializer.Serialize(new { envelope = Convert.ToBase64String(item.Envelope) }))
        };
    }
}
