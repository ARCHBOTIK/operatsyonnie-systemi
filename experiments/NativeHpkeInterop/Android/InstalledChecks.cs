using System.Net;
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
    private static Task Write(string key, string value) => SecureStorage.Default.SetAsync(key, value);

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
                if (await SyncProtectedStorage.ReadIdentityAsync() is not null ||
                    await SyncProtectedStorage.ReadEnrollmentAsync() is not null ||
                    await Read(EditorId) is not null || await Read("test.writer") is not null)
                    throw new InvalidDataException();
                Offline(root, false);
                return;
            }
            if (phase is not ("enroll" or "resume") || port is < 1 or > 65535) throw new InvalidDataException();
            Offline(root, false);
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
                var owner = await engine.EnrollAsync(profile, ct);
                await engine.RefreshAsync(profile, ct);
                var pair = new DevicePairingWorkflow(new DevicePairingClient(http, "1.2.0"),
                    () => Read(EditorId), value => Write(EditorId, value), hpke);
                var progress = await pair.UpdateAsync(peer.Validate(), ct) ?? throw new InvalidDataException();
                var challenge = progress.Challenge;
                if (challenge.Version != 2) throw new InvalidDataException();
                var fingerprint = DevicePairingClient.Fingerprint(challenge.PublicKey, challenge.RecipientKey);
                var approval = new OwnerPairingApproval(challenge.RequestId, fingerprint, Guid.NewGuid(), "editor");
                var publisher = new OwnerEnrollmentWorkflow(http, "1.2.0", hpke, SyncProtectedStorage.ReadIdentityAsync,
                    () => Read("test.offer"), value => Write("test.offer", value), Lease);
                var token = await engine.CredentialAsync(profile, ct) ?? throw new InvalidDataException();
                await publisher.ApproveAsync(profile, approval, engine.Active!, token, ct);
                var accepted = await editor.EnrollAsync(peer, ct);
                if (editor.Active!.KeyCommitment != engine.Active!.KeyCommitment) throw new InvalidDataException();
                var snapshot = await rotation.InspectAsync(profile, ct);
                await rotation.BeginOwnerAsync(profile, owner.Device, snapshot.Version, accepted.Device, engine.Active, ct);
                if (await Read(SyncProtectedStorage.Rotation) is null) throw new InvalidDataException();
                return;
            }

            var state = await SyncProtectedStorage.ReadEnrollmentAsync() ?? throw new InvalidDataException();
            if (JsonSerializer.Deserialize(state, EnrollmentJson.Default.ProtectedEnrollmentState)?.ActiveToken is null)
                throw new InvalidDataException();
            if (!await rotation.ResumeOwnerAsync(profile, profile.OwnerDevice, engine, ct)) throw new InvalidDataException();
            var next = await SyncProtectedStorage.ReadProfileAsync() ?? throw new InvalidDataException();
            if (next.Epoch != 2 || engine.Active?.Epoch != 2) throw new InvalidDataException();
            try { await editor.RefreshAsync(peer, ct); throw new InvalidOperationException(); }
            catch (PairingHttpException e) when (e.Status == HttpStatusCode.Forbidden) { }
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
                         EditorId, EditorState, "test.writer", "test.offer" })
                SecureStorage.Default.Remove(key);
#endif
        }
        finally { session.Lock(); session.Dispose(); }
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
    private sealed class Loopback(int port) : DelegatingHandler(new SocketsHttpHandler
        { AllowAutoRedirect = false, UseProxy = false, UseCookies = false })
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var uri = request.RequestUri!;
            if (uri.Scheme != "https" || uri.Host is not ("sync.example" or "nonce.example")) throw new InvalidDataException();
            request.RequestUri = new Uri($"http://127.0.0.1:{port}{uri.PathAndQuery}");
            return base.SendAsync(request, ct);
        }
    }
}
