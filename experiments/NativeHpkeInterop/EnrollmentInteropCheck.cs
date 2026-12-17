using System.Buffers.Text;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecurePassword.SyncStorage;
using SecurePassword.Views.Sync;

namespace SecurePassword.NativeHpkeInterop;

internal static class EnrollmentInteropCheck
{
    internal static async Task Run(IAuthenticatedHpke hpke, string serverScript)
    {
        var start = new ProcessStartInfo("node") { RedirectStandardInput = true, RedirectStandardOutput = true, UseShellExecute = false };
        start.ArgumentList.Add(serverScript);
        using var server = Process.Start(start) ?? throw new InvalidOperationException();
        using var owner = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ownerPrivate = hpke.GeneratePrivateKey(); var epochKey = RandomNumberGenerator.GetBytes(32); var receipt = RandomNumberGenerator.GetBytes(32);
        string? identity = null, state = null; long? generation = 1;
        var vault = Guid.NewGuid(); var ownerDevice = Guid.NewGuid();
        var scope = PairingOrigin.Parse("https://sync.example", vault);
        try
        {
            await server.StandardInput.WriteLineAsync(JsonSerializer.Serialize(new { synthetic = true, origin = scope.Origin,
                owner = new { vault, device = ownerDevice, subject = Guid.NewGuid(), publicKey = DevicePairingClient.PublicKey(owner),
                    recipientKey = Base64Url.EncodeToString(hpke.PublicKey(ownerPrivate)), epoch = 1, visibility = "uniform-vault", kind = "shared" } }));
            using var ready = JsonDocument.Parse(await server.StandardOutput.ReadLineAsync() ?? throw new InvalidDataException());
            var loopback = new Uri($"http://127.0.0.1:{ready.RootElement.GetProperty("port").GetInt32()}");
            using var http = new HttpClient(new LoopbackTransport(loopback));
            async Task<T> Post<T>(string route, object body, string? token = null)
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(scope.Uri, "/sync/v1/" + route)) { Content = JsonContent.Create(body) };
                request.Headers.Add("X-SecurePassword-Client-Version", "1.2.0");
                if (token is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                using var response = await http.SendAsync(request);
                if (!response.IsSuccessStatusCode) throw new InvalidOperationException($"Synthetic control operation failed: {(int)response.StatusCode}");
                return (await response.Content.ReadFromJsonAsync<T>())!;
            }
            async Task Command(object command)
            {
                await server.StandardInput.WriteLineAsync(JsonSerializer.Serialize(command));
                if (await server.StandardOutput.ReadLineAsync() != "ok") throw new InvalidDataException();
            }
            // Actual trusted genesis + actual challenge/register; no fixture mint.
            var ownerToken = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
            var hash = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(ownerToken)));
            var ownerChallenge = await Post<CredentialChallenge>("credentials/challenge", new CredentialRequest(scope.Origin, vault, ownerDevice, 1, Guid.NewGuid(), hash));
            var signed = owner.SignData(Encoding.ASCII.GetBytes(string.Join('\n', "SecurePassword device credential", "1", scope.Origin,
                vault.ToString("D"), ownerDevice.ToString("D"), "1", ownerChallenge.ChallengeId.ToString("D"), ownerChallenge.Challenge,
                ownerChallenge.ExpiresAt.ToString(System.Globalization.CultureInfo.InvariantCulture), hash, ownerChallenge.RequestId.ToString("D"))),
                HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            await Post<CredentialAccepted>("credentials/register", new CredentialProof(scope.Origin, vault, ownerDevice, 1, ownerChallenge.RequestId,
                hash, ownerChallenge.ChallengeId, ownerChallenge.Challenge, ownerChallenge.ExpiresAt, ownerToken, Base64Url.EncodeToString(signed)));
            var transport = new DevicePairingClient(http, "1.2.0");
            var pairing = new DevicePairingWorkflow(transport, () => Task.FromResult(identity), value => { identity = value; return Task.CompletedTask; }, hpke);
            async Task ApproveNewAsync()
            {
                var progress = (await pairing.UpdateAsync(scope, default))!;
                var fingerprint = DevicePairingClient.Fingerprint(progress.Challenge.PublicKey, progress.Challenge.RecipientKey);
                var review = await transport.ReviewAsync(scope, progress.Challenge.RequestId, fingerprint, ownerToken, default, 2);
                await transport.DecideAsync(scope, progress.Challenge.RequestId, fingerprint, review, true, owner, ownerToken, default, 2);
                var context = new PairingEpochScope(scope.Origin, vault, progress.Challenge.RequestId, progress.Challenge.Challenge,
                    progress.Challenge.ExpiresAt, ownerDevice, 1, fingerprint);
                var packet = new PairingEpochBox(hpke).SealWithReceipt(context, ownerPrivate, Base64Url.DecodeFromChars(progress.Challenge.RecipientKey!), epochKey, receipt);
                await Post<JsonElement>("pairing/offer", new { vault, requestId = progress.Challenge.RequestId, epoch = 1, subject = Guid.NewGuid(), role = "editor",
                    packet = Base64Url.EncodeToString(packet), commitment = Base64Url.EncodeToString(SHA256.HashData(receipt)) }, ownerToken);
            }
            await ApproveNewAsync();
            var profile = new SyncBootstrapProfile(scope.Origin, vault, ownerDevice, Base64Url.EncodeToString(hpke.PublicKey(ownerPrivate)), 1,
                "editor", "https://nonce.example", Guid.NewGuid().ToString("D"), 100);
            DeviceEnrollmentWorkflow Workflow() => new(http, "1.2.0", hpke, () => Task.FromResult(identity), () => Task.FromResult(state),
                value => { state = value; return Task.CompletedTask; }, () => generation);
            await Command(new { lose = $"/sync/v1/vaults/{vault:D}/devices" });
            using (var first = Workflow())
            {
                try { await first.EnrollAsync(profile, default); throw new InvalidOperationException("Lost response was not observed."); }
                catch (HttpRequestException) { }
                if (first.Active is not null) throw new InvalidOperationException("Key activated without enrollment result.");
            }
            var beforeRetry = JsonSerializer.Deserialize(state!,EnrollmentJson.Default.ProtectedEnrollmentState)!;
            var originalIdentity = identity;
            var committedState = state;
            state = identity = null;
            await ApproveNewAsync();
            var pendingIdentity = identity;
            await Command(new { drop = $"/sync/v1/vaults/{vault:D}/devices" });
            using (var interrupted = Workflow())
            {
                try { await interrupted.EnrollAsync(profile, default); throw new InvalidOperationException("Request was not interrupted"); }
                catch (HttpRequestException) { }
                if (identity != pendingIdentity || interrupted.Active is not null ||
                    JsonSerializer.Deserialize(state!, EnrollmentJson.Default.ProtectedEnrollmentState) is not
                        { ReceiptConfirmed: true, NeedsDeviceReceipt: true, ExpiredWithoutGrant: false })
                    throw new InvalidDataException("Unknown grant was discarded");
            }
            // Real elapsed time keeps the independent client and server clocks aligned.
            await Task.Delay(TimeSpan.FromSeconds(61));
            using (var expired = Workflow())
            {
                try { await expired.EnrollAsync(profile, default); throw new InvalidDataException("Expired grant accepted"); }
                catch (EnrollmentExpiredException) { }
                Task RemoveIdentity() { identity = null; return Task.CompletedTask; }
                Task RemoveState() { state = null; return Task.CompletedTask; }
                if (await expired.FinishExpiredAsync(profile, () => Task.FromResult(false), RemoveIdentity, RemoveState, default)
                    || identity != pendingIdentity || expired.Active is not null) throw new InvalidDataException();
                try { await expired.FinishExpiredAsync(profile, () => Task.FromResult(true), RemoveIdentity,
                    () => throw new IOException("Synthetic interruption"), default); throw new InvalidDataException(); }
                catch (IOException) { }
                using var restarted = Workflow();
                if (!await restarted.FinishExpiredAsync(profile, () => Task.FromResult(true), RemoveIdentity, RemoveState, default)
                    || state is not null || identity is not null) throw new InvalidDataException();
                var fresh = await pairing.UpdateAsync(scope, default);
                if (fresh?.Status.State != "pending_approval" || identity == pendingIdentity) throw new InvalidDataException();
            }
            Console.WriteLine("PASS network ambiguity, pre-commit TTL, explicit cleanup restart and fresh owner approval required");
            state = committedState;
            identity = originalIdentity;
            using var resumed = Workflow();
            if(JsonSerializer.Deserialize(state!,EnrollmentJson.Default.ProtectedEnrollmentState)?.NeedsDeviceReceipt!=true)
                throw new InvalidDataException("A missing devices receipt must take precedence over rotation queries.");
            var accepted = await resumed.EnrollAsync(profile, default);
            var restored = JsonSerializer.Deserialize(state!,EnrollmentJson.Default.ProtectedEnrollmentState)!;
            if(restored.NeedsDeviceReceipt || restored.EnrollmentId is null || restored.Device != beforeRetry.Device ||
               restored.EnrollmentIdempotency != beforeRetry.EnrollmentIdempotency || originalIdentity != identity ||
               restored.EnrollmentToken != beforeRetry.EnrollmentToken)
                throw new InvalidDataException("The recovered receipt was not persisted.");
            if (resumed.Active!.KeyCommitment != Convert.ToHexStringLower(SHA256.HashData(epochKey))) throw new InvalidDataException();
            await Command(new { lose = "/sync/v1/credentials/register" });
            try { await resumed.RefreshAsync(profile, default); throw new InvalidOperationException("Lost refresh response was not observed."); }
            catch (HttpRequestException) { }
            await resumed.RefreshAsync(profile, default);
            await Command(new { delay = 250 });
            var pending = resumed.RefreshAsync(profile, default);
            await Task.Delay(50); generation = null; resumed.Dispose();
            try { await pending; throw new InvalidOperationException("Old session published a credential."); }
            catch (InvalidOperationException e) when (e.Message == "Vault session changed.") { }
            generation = 2;
            using var next = Workflow(); await next.EnrollAsync(profile, default);
            await Command(new { vault, revoke = accepted.Device });
            try { await next.RefreshAsync(profile, default); throw new InvalidOperationException("Revoked device refreshed."); }
            catch (PairingHttpException e) when (e.Status == HttpStatusCode.Forbidden) { }
            if (next.Active is not null) throw new InvalidOperationException("Revoked epoch remained active.");
            Console.WriteLine("PASS production client/server enrollment, lost devices response, protected resume, real HPKE receipt, refresh retry, session fence and revoke");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ownerPrivate); CryptographicOperations.ZeroMemory(epochKey); CryptographicOperations.ZeroMemory(receipt);
            identity = state = null;
            if (!server.HasExited)
            {
                await server.StandardInput.WriteLineAsync("{\"stop\":true}");
                if (!server.WaitForExit(5000)) { server.Kill(entireProcessTree: true); server.WaitForExit(); }
            }
        }
    }
    private sealed class LoopbackTransport(Uri origin) : HttpMessageHandler
    {
        private readonly HttpMessageInvoker inner = new(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false });
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        { request.RequestUri = new Uri(origin, request.RequestUri!.PathAndQuery); return inner.SendAsync(request, ct); }
        protected override void Dispose(bool disposing) { if (disposing) inner.Dispose(); base.Dispose(disposing); }
    }
}
