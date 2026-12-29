using System.Net;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using SecurePassword;
using SecurePassword.Views.Sync;
using SecurePassword.SyncStorage;

namespace SecurePassword.NativeHpkeInterop;

// Compiled only into isolated test copies on Android and Windows. Each phase
// runs in a new application process. Only public genesis leaves app storage.
internal static class InstalledChecks
{
    private const string EditorId = "test.editor.identity";
    private const string EditorState = "test.editor.enrollment";
    private static Task<string?> Read(string key) => SecureStorage.Default.GetAsync(key);
    private static Task Write(string key, string value) => SyncProtectedStorage.WriteAsync(key, value);
    internal static string Step { get; private set; } = "provider";

    internal static async Task Run(string root, string phase, int port)
    {
        var hpke = DevicePairingPage.SharedHpke ?? throw new InvalidDataException();
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        var ct = limit.Token;
        var session = new VaultSessionService();
        long? Lease() => session.IsAuthenticated ? session.Generation : null;
        session.MarkAuthenticated();
        try
        {
            if (phase == "bootstrap")
            {
                Step = "bootstrap";
#if ANDROID
                using var store = TestKeyStore();
                if (store.Size() != 0) throw new InvalidDataException("A fresh test package is required.");
#endif
                Offline(root, true);
                var input = new OwnerBootstrapRequest("https://sync.example", Guid.NewGuid(), Guid.NewGuid(),
                    "shared", "https://nonce.example", Guid.NewGuid().ToString("D"), 32);
                var owner = await OwnerBootstrap.CreateAsync(input, hpke,
                    async () => await SyncProtectedStorage.ReadIdentityAsync() is not null,
                    value => Write(SyncProtectedStorage.Owner, value), Lease, ct);
                File.WriteAllText(Path.Combine(root, "genesis.json"),
                    JsonSerializer.Serialize(owner.Genesis, BootstrapJson.Default.OwnerGenesis));
                File.WriteAllText(Path.Combine(root, "authority.txt"), input.AuthorityId);
                return;
            }
            if (phase == "invalidated")
            {
                Step = "invalidated";
                if (await SyncProtectedStorage.ReadIdentityAsync() is not null ||
                    await SyncProtectedStorage.ReadEnrollmentAsync() is not null ||
                    await Read(EditorId) is not null || await Read("test.writer") is not null)
                    throw new InvalidDataException();
                Offline(root, false);
#if WINDOWS && SP057_ACCEPTANCE
                await VerifyPending(root, session, null, ct);
#endif
                return;
            }
            Step = "transport arguments";
            if (phase is not ("enroll" or "resume") || port is < 1 or > 65535) throw new InvalidDataException();
            Step = "offline reopen";
            Offline(root, false);
            Step = "cold profile";
            var profile = await SyncProtectedStorage.ReadProfileAsync() ?? throw new InvalidDataException();
            var peer = profile with { Role = "editor" };
            using var http = new HttpClient(new Loopback(port));
            using var engine = new DeviceEnrollmentWorkflow(http, "1.2.0", hpke,
                SyncProtectedStorage.ReadIdentityAsync, SyncProtectedStorage.ReadEnrollmentAsync,
                SyncProtectedStorage.SaveEnrollmentAsync, Lease);
            using var editor = new DeviceEnrollmentWorkflow(http, "1.2.0", hpke, () => Read(EditorId),
                () => Read(EditorState), value => Write(EditorState, value), Lease);
            var rotation = new DeviceRotationWorkflow(http, "1.2.0", hpke, SyncProtectedStorage.ReadIdentityAsync,
                () => Read(SyncProtectedStorage.Rotation), value => Write(SyncProtectedStorage.Rotation, value),
                engine.CredentialAsync, Lease);
            if (phase == "enroll")
            {
                Step = "owner proof";
                var owner = await engine.EnrollAsync(profile, ct);
                await engine.RefreshAsync(profile, ct);
                Step = "pairing challenge";
                var pair = new DevicePairingWorkflow(new DevicePairingClient(http, "1.2.0"),
                    () => Read(EditorId), value => Write(EditorId, value), hpke);
                var progress = await pair.UpdateAsync(peer.Validate(), ct) ?? throw new InvalidDataException();
                var challenge = progress.Challenge;
                if (challenge.Version != 2) throw new InvalidDataException();
                var fingerprint = DevicePairingClient.Fingerprint(challenge.PublicKey, challenge.RecipientKey);
                var approval = new OwnerPairingApproval(challenge.RequestId, fingerprint, Guid.NewGuid(), "editor");
                var publisher = new OwnerEnrollmentWorkflow(http, "1.2.0", hpke, SyncProtectedStorage.ReadIdentityAsync,
                    () => Read("test.offer"), value => Write("test.offer", value), Lease);
                Step = "approval";
                var token = await engine.CredentialAsync(profile, ct) ?? throw new InvalidDataException();
                await publisher.ApproveAsync(profile, approval, engine.Active!, token, ct);
                Step = "editor enrollment";
                var accepted = await editor.EnrollAsync(peer, ct);
                if (editor.Active!.KeyCommitment != engine.Active!.KeyCommitment) throw new InvalidDataException();
                Step = "bidirectional encrypted vault";
                await Exchange(root, port, profile, peer, engine, editor, accepted.Device, session, ct);
                Step = "begin rotation";
                var snapshot = await rotation.InspectAsync(profile, ct);
                var identity=JsonSerializer.Deserialize((await SyncProtectedStorage.ReadIdentityAsync())!,PairingJson.Default.LocalPairingRequest)!;
                var roster=DeviceRotationWorkflow.RecipientDigest([new(owner.Device,identity.Challenge!.PublicKey,identity.RecipientKey!,"owner")]);
                await rotation.BeginOwnerAsync(profile, owner.Device, snapshot.Version, accepted.Device, engine.Active, ct,
                    reviewedDigest: DeviceRotationWorkflow.OperationDigest(profile.Vault,profile.Epoch,2,accepted.Device,null,roster));
                await SaveCapacitySample();
                return;
            }

            Step = "cold enrollment";
            var state = await SyncProtectedStorage.ReadEnrollmentAsync() ?? throw new InvalidDataException();
            await CheckCapacitySample();
            if (JsonSerializer.Deserialize(state, EnrollmentJson.Default.ProtectedEnrollmentState)?.ActiveToken is null)
                throw new InvalidDataException();
            Step = "resume rotation";
            if (!await rotation.ResumeOwnerAsync(profile, profile.OwnerDevice, engine, ct)) throw new InvalidDataException();
            var next = await SyncProtectedStorage.ReadProfileAsync() ?? throw new InvalidDataException();
            if (next.Epoch != 2 || engine.Active?.Epoch != 2) throw new InvalidDataException();
            try { await editor.RefreshAsync(peer, ct); throw new InvalidOperationException(); }
            catch (PairingHttpException e) when (e.Status == HttpStatusCode.Forbidden) { }
#if WINDOWS && SP057_ACCEPTANCE
            Step = "pending after rotation and revoke";
            await VerifyPending(root, session, engine.Active, ct);
#endif
            Step = "reserve";
            var writer = new NonceWriterSession(http, "1.2.0", root, () => Read("test.writer"),
                value => Write("test.writer", value));
            var epoch = engine.Active;
            await writer.OpenAsync(next, next.OwnerDevice, epoch, t => engine.CredentialAsync(next, t), ct);
            var first = await writer.ReserveAsync(ct);
            var second = await writer.ReserveAsync(ct);
            if (first.Length != 12 || second.Length != 12 || first.SequenceEqual(second)) throw new InvalidDataException();
            session.Lock();
            RejectOldKey(epoch);
            session.MarkAuthenticated();
            RejectOldKey(epoch);
#if ANDROID
            // Invalidate only the fresh instrumentation package's own MAUI key.
            // Preserve ciphertext and check it in another process, without a cached key.
            Step = "invalidate test key";
            using var keys = TestKeyStore();
            if (keys.Size() != 1 || await Read(SyncProtectedStorage.Owner) is null) throw new InvalidDataException();
            var alias = keys.Aliases()!.NextElement()!.ToString()!;
            if (!alias.StartsWith("com.hillariot.vaultpass.hpkeinterop1205.", StringComparison.Ordinal))
                throw new InvalidDataException();
            keys.DeleteEntry(alias);
            if (keys.ContainsAlias(alias)) throw new InvalidDataException();
#elif WINDOWS
            // Windows checks missing protected values, not OS key invalidation.
            foreach (var key in new[] { SyncProtectedStorage.Owner, SyncProtectedStorage.Rotation,
                         EditorId, EditorState, "test.writer", "test.offer", "test.owner.writer", "test.editor.writer",
                         "securepassword.sync-consent.v1" })
                SecureStorage.Default.Remove(key);
#endif
        }
        finally { session.Lock(); session.Dispose(); }
    }

    // Measure cold storage round-trip capacity, not recipient approval or server
    // throughput. Never pass these synthetic envelopes to the workflow.
    private static async Task SaveCapacitySample()
    {
        var json = await Read(SyncProtectedStorage.Rotation) ?? throw new InvalidDataException();
        var pending = JsonSerializer.Deserialize(json, RotationJson.Default.ProtectedRotation)
            ?? throw new InvalidDataException();
        static string RandomText(int bytes) => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(bytes));
        var packets = Enumerable.Range(0, 256).Select(_ => new RotationEnvelope(Guid.NewGuid(), Guid.NewGuid(),
            RandomText(32), DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeMilliseconds(), RandomText(112), RandomText(32))).ToArray();
        var sample = pending with { Packets = packets, Key = RandomText(32) };
        var content = JsonSerializer.SerializeToUtf8Bytes(sample, RotationJson.Default.ProtectedRotation);
        await Write("test.capacity", System.Text.Encoding.UTF8.GetString(content));
        await Write("test.capacity.sha", Convert.ToHexString(SHA256.HashData(content)));
    }

    private static async Task CheckCapacitySample()
    {
        var sample = await Read("test.capacity") ?? throw new InvalidDataException();
        var expected = await Read("test.capacity.sha");
        if (Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(sample))) != expected ||
            JsonSerializer.Deserialize(sample, RotationJson.Default.ProtectedRotation)?.Packets?.Length != 256)
            throw new InvalidDataException();
        SecureStorage.Default.Remove("test.capacity");
        SecureStorage.Default.Remove("test.capacity.sha");
    }

#if ANDROID
    private static Java.Security.KeyStore TestKeyStore()
    {
        if (Android.App.Application.Context.PackageName != "com.hillariot.vaultpass.hpkeinterop1205")
            throw new InvalidDataException();
        var keys = Java.Security.KeyStore.GetInstance("AndroidKeyStore")!;
        keys.Load(null);
        return keys;
    }
#endif

    private static void RejectOldKey(ActiveSyncEpoch epoch)
    {
        try { epoch.RequireCurrent(); }
        catch (InvalidOperationException) { return; }
        throw new InvalidDataException();
    }

#if WINDOWS && SP057_ACCEPTANCE
    // Keep the protected guard in the installed probe. The public constructor
    // deliberately rejects an activated database, including after revocation.
    private static async Task<SyncJournal> OpenOwner(string path, Uri origin, Guid vault, Guid device,
        CancellationToken ct)
    {
        const string consent = "securepassword.sync-consent.v1";
        async Task<string> Binding() => await Read("test.owner.scope") ?? throw new InvalidDataException();
        var activation = new SyncActivation(path, () => Read(consent), value => Write(consent, value));
        var journal = await activation.OpenAsync(new(origin, vault, device), await Binding(), false,
            Binding, ct.ThrowIfCancellationRequested, ct);
        journal.RequireFresh();
        return journal;
    }
#endif

    private static async Task Exchange(string root, int port, SyncBootstrapProfile profile, SyncBootstrapProfile peer,
        DeviceEnrollmentWorkflow owner, DeviceEnrollmentWorkflow editor, Guid editorId, VaultSessionService session, CancellationToken ct)
    {
        using var http = new HttpClient(new Loopback(port));
        var keys = new keyManager(Path.Combine(root, "offline-keys.dat"));
        keys.LoadKeyFile("Synthetic-only-Stage4!A921");
        try
        {
            async Task Round(string name, SyncBootstrapProfile p, Guid device,
                DeviceEnrollmentWorkflow client, string action, string? expected, bool interrupt = false)
            {
                string PathFor(string file) => Path.Combine(root, name + "-" + file);
                var notes = new SecureRepository<NoteEntry>(PathFor("notes.dat"), keys) { TrackChanges = true };
                var cards = new SecureRepository<CardEntry>(PathFor("cards.dat"), keys) { TrackChanges = true };
                var passwords = new SecureRepository<PasswordEntry>(PathFor("passwords.dat"), keys) { TrackChanges = true };
                var local = new VaultProjection(passwords, cards, notes);
                string path = PathFor("journal.sqlite");
#if WINDOWS && SP057_ACCEPTANCE
                if (name == "owner")
                {
                    path = FileWorker.ResolvePath("sync-events.sqlite");
                    if (action == "create" && !interrupt)
                    {
                        // Never activate this window. Consent must persist without any network.
                        using var runtime = new VaultSyncRuntime(new Window(), session, keys, passwords, cards, notes);
                        if (runtime.Configured) throw new InvalidDataException();
                        await Write(SyncProtectedStorage.Profile, JsonSerializer.Serialize(
                            p with { AuthorityId = Guid.NewGuid().ToString("D") }, EnrollmentJson.Default.SyncBootstrapProfile));
                        try
                        {
                            await runtime.EnableAsync(session.Generation, ct);
                            throw new InvalidOperationException("Substituted authority accepted");
                        }
                        catch (InvalidDataException) when (!runtime.Configured) { }
                        finally { SecureStorage.Default.Remove(SyncProtectedStorage.Profile); }
                        // A locally encrypted row predating sync consent.
                        notes.TrackChanges = false;
                        notes.AddAndSave(new() { Id = 1, Title = "synthetic", Content = "create" });
                        notes.TrackChanges = true;
                        var (approval, _, _, first) = await runtime.PreviewAsync(ct);
                        if (!first) throw new InvalidDataException();
                        await Write("test.owner.scope", approval[..approval.IndexOf(':')]);
                        await runtime.MigrateAsync(session.Generation, ct, approval, false, null, () => Task.FromResult(false));
                        if (runtime.Configured || notes.getAll().Single().Sync is not null) throw new InvalidDataException();
                        var (confirmation, _, undo, fresh) = await runtime.PreviewAsync(ct);
                        if (!undo || fresh || confirmation != approval) throw new InvalidDataException();
                        await runtime.MigrateAsync(session.Generation, ct, confirmation, false, null);
                        if (notes.getAll().Single().Sync is not { Dirty: true }) throw new InvalidDataException();
                        if (!runtime.Configured || await Read("securepassword.sync-consent.v1") is null) throw new InvalidDataException();
                    }
                }
#endif
                void Change<T>(SecureRepository<T> repo, T item) where T : class, IHasID, new()
                {
                    if (action == "read") return;
                    if (action == "create") { item.Id = repo.NextId(); repo.AddAndSave(item); return; }
                    var old = repo.getAll().Single();
                    item.Id = old.Id;
                    if (action == "delete") repo.RemoveAndSave(old.Id, old.Sync!.Revision);
                    else repo.UpdateAndSave(item, old.Sync!.Revision);
                }
#if WINDOWS && SP057_ACCEPTANCE
                if (name != "owner" || action != "create" || interrupt)
#endif
                    Change(notes, new NoteEntry { Title = "synthetic", Content = action });
                Change(cards, new CardEntry { Title = "synthetic", CardNumber = "000000000000", BankName = action });
                Change(passwords, new PasswordEntry { Title = "synthetic", Login = "sample", Password = action });
#if WINDOWS && SP057_ACCEPTANCE
                var journal = name == "owner" ? await OpenOwner(path, new Uri(p.Origin), p.Vault, device, ct)
                    : new SyncJournal(path, new Uri(p.Origin), p.Vault, device);
#else
                var journal = new SyncJournal(path, new Uri(p.Origin), p.Vault, device);
#endif
                var slot = "test." + name + ".writer";
                var writer = new NonceWriterSession(http, "1.2.0", root, () => Read(slot), value => Write(slot, value));
                var epoch = client.Active ?? throw new InvalidDataException();
                await writer.OpenAsync(p, device, epoch, token => client.CredentialAsync(p, token), ct);
                using var channel = new HttpSyncChannel(journal.Scope, p.Epoch, "1.2.0",
                    async token => await client.CredentialAsync(p, token) ?? throw new InvalidDataException(),
                    new HttpClient(new Loopback(port, interrupt)));
                var sync = new VaultSync(journal, channel, local, epoch, writer.ReserveAsync, epoch.RequireCurrent);
                if (interrupt)
                {
                    try { await sync.RunAsync(ct); throw new InvalidDataException(); }
                    catch (TimeoutException) when (journal.PendingCount == 3) { }
                    var batch = journal.PreparePush()!;
                    File.WriteAllBytes(PathFor("batch.sha256"), SHA256.HashData(batch.Body));
                    File.WriteAllText(PathFor("device.txt"), device.ToString("D"));
                    notes.AddAndSave(new() { Id = notes.NextId(), Content = "offline" });
                    return;
                }
                var result = await sync.RunAsync(ct);
                if (result.Pending != 0 || result.Review is not null || journal.ReadPendingAcknowledgement() is not null)
                    throw new InvalidDataException();
                if (expected is null)
                {
                    if (local.Entries().Count(x => x.Sync!.Deleted) != 3 || notes.getAll().Any() ||
                        cards.getAll().Any() || passwords.getAll().Any()) throw new InvalidDataException();
                }
                else if (new SecureRepository<NoteEntry>(PathFor("notes.dat"), keys).getAll().Single().Content != expected ||
                    new SecureRepository<CardEntry>(PathFor("cards.dat"), keys).getAll().Single().BankName != expected ||
                    new SecureRepository<PasswordEntry>(PathFor("passwords.dat"), keys).getAll().Single().Password != expected)
                    throw new InvalidDataException();
            }
            await Round("owner", profile, profile.OwnerDevice, owner, "create", "create");
            await Round("editor", peer, editorId, editor, "read", "create");
            await Round("editor", peer, editorId, editor, "update", "update");
            await Round("owner", profile, profile.OwnerDevice, owner, "read", "update");
            await Round("owner", profile, profile.OwnerDevice, owner, "delete", null);
            await Round("editor", peer, editorId, editor, "read", null);
#if WINDOWS && SP057_ACCEPTANCE
            await Round("editor", peer, editorId, editor, "create", null, true);
            // A second creation on the owner uses the already configured journal.
            await Round("owner", profile, profile.OwnerDevice, owner, "create", null, true);
#endif
        }
        finally { keys.ClearLoadedKey(); }
    }

#if WINDOWS && SP057_ACCEPTANCE
    private static async Task VerifyPending(string root, VaultSessionService session, ActiveSyncEpoch? next, CancellationToken ct)
    {
        var keys = new keyManager(Path.Combine(root, "offline-keys.dat"));
        keys.LoadKeyFile("Synthetic-only-Stage4!A921");
        try
        {
            var genesis = JsonSerializer.Deserialize(File.ReadAllText(Path.Combine(root, "genesis.json")), BootstrapJson.Default.OwnerGenesis)!;
            foreach (var name in new[] { "owner", "editor" })
            {
                string FileFor(string file) => Path.Combine(root, name + "-" + file);
                var path = name == "owner" ? FileWorker.ResolvePath("sync-events.sqlite") : FileFor("journal.sqlite");
                var device = Guid.Parse(File.ReadAllText(FileFor("device.txt")));
                var notes = new SecureRepository<NoteEntry>(FileFor("notes.dat"), keys);
                var cards = new SecureRepository<CardEntry>(FileFor("cards.dat"), keys);
                var passwords = new SecureRepository<PasswordEntry>(FileFor("passwords.dat"), keys);
                var local = new VaultProjection(passwords, cards, notes);
                if (next is null && name == "owner")
                {
                    using var runtime = new VaultSyncRuntime(new Window(), session, keys, passwords, cards, notes);
                    try { await runtime.EnableAsync(session.Generation, ct); throw new InvalidOperationException(); }
                    catch (InvalidDataException) { }
                    if (await SyncProtectedStorage.ReadIdentityAsync() is not null) throw new InvalidDataException();
                    try
                    {
                        await OpenOwner(path, new Uri("https://sync.example"), genesis.Vault, device, ct);
                        throw new InvalidDataException("A missing protected checkpoint was accepted.");
                    }
                    catch (JournalRecoveryException) { }

                    // Forensic check only. Never open a disconnected protected
                    // journal for dispatch or bless it by creating a new proof.
                    using var db = new Microsoft.Data.Sqlite.SqliteConnection(
                        new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder
                        {
                            DataSource = path, Mode = Microsoft.Data.Sqlite.SqliteOpenMode.ReadOnly, Pooling = false
                        }.ToString());
                    db.Open();
                    using var command = db.CreateCommand();
                    command.CommandText = "SELECT body, (SELECT count(*) FROM outbox WHERE accepted=0) FROM prepared_push";
                    using var row = command.ExecuteReader();
                    if (local.Dirty != 1 || notes.getAll().Single(x => x.Sync!.Dirty).Content != "offline" ||
                        !row.Read() || row.GetInt64(1) != 3 ||
                        !SHA256.HashData(row.GetFieldValue<byte[]>(0)).SequenceEqual(File.ReadAllBytes(FileFor("batch.sha256"))))
                        throw new InvalidDataException();
                    continue;
                }
                var journal = name == "owner" ? await OpenOwner(path, new Uri("https://sync.example"), genesis.Vault, device, ct)
                    : new SyncJournal(path, new Uri("https://sync.example"), genesis.Vault, device);
                if (next is not null && name == "owner")
                {
                    // Fail if the new epoch even tries to fetch a credential for the old batch.
                    using var channel = new HttpSyncChannel(journal.Scope, next.Epoch, "1.2.0",
                        _ => throw new InvalidDataException("Stale batch requested transport"));
                    try
                    {
                        await new VaultSync(journal, channel, local, next,
                            _ => throw new InvalidDataException("Unexpected reservation"), next.RequireCurrent).RunAsync(ct);
                        throw new InvalidDataException();
                    }
                    catch (EpochChangedException) { }
                }
                if (local.Dirty != 1 || notes.getAll().Single(x => x.Sync!.Dirty).Content != "offline" ||
                    journal.PendingCount != 3 || !SHA256.HashData(journal.PreparePush()!.Body)
                        .SequenceEqual(File.ReadAllBytes(FileFor("batch.sha256")))) throw new InvalidDataException();
            }
        }
        finally { keys.ClearLoadedKey(); }
    }
#endif

    private static void Offline(string root, bool create)
    {
        const string password = "Synthetic-only-Stage4!A921";
        var keys = new keyManager(Path.Combine(root, "offline-keys.dat"));
        if (create) keys.CreateKeyFile(password);
        else keys.LoadKeyFile(password);
        try
        {
            var notes = new SecureRepository<NoteEntry>(Path.Combine(root, "offline-notes.dat"), keys);
            if (create)
            {
                notes.AddAndSave(new NoteEntry { Id = 1, Title = "Test", Content = "first" });
                notes.UpdateAndSave(new NoteEntry { Id = 1, Title = "Test", Content = "second" });
            }
            if (notes.getAll().Single().Content != "second") throw new InvalidDataException();
        }
        finally { keys.ClearLoadedKey(); }
    }

    // Only the synthetic origins can reach the test server through adb reverse.
    private sealed class Loopback(int port, bool interrupt = false) : DelegatingHandler(new SocketsHttpHandler
        { AllowAutoRedirect = false, UseProxy = false, UseCookies = false })
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var uri = request.RequestUri!;
            if (uri.Scheme != "https" || uri.Host is not ("sync.example" or "nonce.example")) throw new InvalidDataException();
            if (interrupt && request.Method == HttpMethod.Post && uri.AbsolutePath.EndsWith("/changes", StringComparison.Ordinal))
                throw new TimeoutException();
            request.RequestUri = new Uri($"http://127.0.0.1:{port}{uri.PathAndQuery}");
            return base.SendAsync(request, ct);
        }
    }
}
