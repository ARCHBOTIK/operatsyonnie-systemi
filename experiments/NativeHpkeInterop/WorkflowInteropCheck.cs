using System.Buffers.Text;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using SecurePassword.SyncStorage;
using SecurePassword.Views.Sync;

namespace SecurePassword.NativeHpkeInterop;

// Transport/protected-store unit doubles; crypto and Workflow are actual shared
// implementations. Does not claim MAUI SecureStorage or production enrollment acceptance.
internal static class WorkflowInteropCheck
{
    internal static async Task Run(IAuthenticatedHpke hpke)
    {
        string? stored = null;
        var scope = PairingOrigin.Parse("https://sync.example", Guid.NewGuid());
        using var http = new HttpClient(new PairingReplies());
        var client = new DevicePairingClient(http, "1.2.0");
        DevicePairingWorkflow Workflow() => new(client, () => Task.FromResult(stored),
            value => { stored = value; return Task.CompletedTask; }, hpke);
        var progress = await Workflow().UpdateAsync(scope, default) ?? throw new InvalidDataException();
        var reopened = await Workflow().UpdateAsync(null, default);
        if (progress != reopened || progress.Challenge.Version != 2) throw new InvalidDataException("v2 resume changed identity.");
        var local = JsonSerializer.Deserialize(stored!, PairingJson.Default.LocalPairingRequest)!;
        var privateKey = Convert.FromBase64String(local.RecipientPrivateKey!);
        var ownerPrivate = hpke.GeneratePrivateKey();
        var epochKey = RandomNumberGenerator.GetBytes(32);
        var receipt = RandomNumberGenerator.GetBytes(32);
        try
        {
            var recipient = Base64Url.DecodeFromChars(progress.Challenge.RecipientKey!);
            if (!hpke.PublicKey(privateKey).SequenceEqual(recipient)) throw new InvalidDataException();
            var context = new PairingEpochScope(scope.Origin, scope.Vault, progress.Challenge.RequestId,
                progress.Challenge.Challenge, progress.Challenge.ExpiresAt, Guid.NewGuid(), 1,
                DevicePairingClient.Fingerprint(progress.Challenge.PublicKey, progress.Challenge.RecipientKey));
            var box = new PairingEpochBox(hpke);
            var packet = box.SealWithReceipt(context, ownerPrivate, recipient, epochKey, receipt);
            var clear = box.OpenWithReceipt(context, hpke.PublicKey(ownerPrivate), privateKey, packet);
            try
            {
                if (!clear.AsSpan(0, 32).SequenceEqual(epochKey) || !clear.AsSpan(32).SequenceEqual(receipt)) throw new InvalidDataException();
            }
            finally { CryptographicOperations.ZeroMemory(clear); }
            using var modified = JsonDocument.Parse(stored!);
            var tampered = local with { RecipientKey = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32)) };
            stored = JsonSerializer.Serialize(tampered, PairingJson.Default.LocalPairingRequest);
            try { await Workflow().UpdateAsync(null, default); throw new InvalidOperationException("Substituted identity accepted."); }
            catch (InvalidDataException) { }
            Console.WriteLine("PASS shared v2 Workflow: real X25519 identity, protected-state resume, Auth epoch receipt and substituted-key rejection");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKey);
            CryptographicOperations.ZeroMemory(ownerPrivate);
            CryptographicOperations.ZeroMemory(epochKey);
            CryptographicOperations.ZeroMemory(receipt);
        }
    }

    private sealed class PairingReplies : HttpMessageHandler
    {
        private PairingChallenge? challenge;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(ct));
            var root = body.RootElement;
            if (request.RequestUri!.AbsolutePath.EndsWith("challenge"))
            {
                challenge = new(root.GetProperty("version").GetInt32(), root.GetProperty("origin").GetString()!,
                    root.GetProperty("vault").GetGuid(), root.GetProperty("requestId").GetGuid(), root.GetProperty("publicKey").GetString()!,
                    Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32)), DateTimeOffset.UtcNow.AddMinutes(2).ToUnixTimeMilliseconds(),
                    root.GetProperty("recipientKey").GetString());
                return new(HttpStatusCode.OK) { Content = JsonContent.Create(challenge) };
            }
            return new(HttpStatusCode.OK) { Content = JsonContent.Create(new PairingResponse(2, challenge!.Vault,
                challenge.RequestId, "approval_recorded", challenge.ExpiresAt)) };
        }
    }
}
