using System.Security.Cryptography;
using System.Text.Json;
using System.Buffers.Text;
using SecurePassword.SyncStorage;

namespace SecurePassword.Views.Sync;

internal sealed record DevicePairingProgress(PairingOrigin Scope, PairingChallenge Challenge, PairingResponse Status);

// Store one pending receiver identity in the platform's protected storage. An explicit
// new request replaces it. Losing the response to the first POST keeps the same request ID.
internal sealed class DevicePairingWorkflow(DevicePairingClient transport, Func<Task<string?>> read, Func<string, Task> save,
    IAuthenticatedHpke? hpke = null)
{
    private readonly SemaphoreSlim gate = new(1, 1);

    internal async Task<DevicePairingProgress?> UpdateAsync(PairingOrigin? newScope, CancellationToken ct,
        string? recipientKey = null)
    {
        DevicePairingClient.ValidateRecipientKey(recipientKey);
        await gate.WaitAsync(ct);
        try
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            LocalPairingRequest request;
            PairingOrigin scope;
            if (newScope is not null)
            {
                scope = newScope;
                var privateKey = key.ExportPkcs8PrivateKey();
                byte[]? recipientPrivate = null;
                try
                {
                    if (hpke is not null)
                    {
                        if (recipientKey is not null) throw new InvalidDataException("Caller cannot substitute the recipient identity.");
                        recipientPrivate = hpke.GeneratePrivateKey();
                        recipientKey = Base64Url.EncodeToString(hpke.PublicKey(recipientPrivate));
                    }
                    request = new(scope.Origin, scope.Vault, Guid.NewGuid(), Convert.ToBase64String(privateKey), null,
                        recipientKey, recipientPrivate is null ? null : Convert.ToBase64String(recipientPrivate));
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(privateKey);
                    if (recipientPrivate is not null) CryptographicOperations.ZeroMemory(recipientPrivate);
                }
                ct.ThrowIfCancellationRequested();
                await save(JsonSerializer.Serialize(request, PairingJson.Default.LocalPairingRequest));
            }
            else
            {
                var stored = await read();
                if (stored is null) return null;
                request = JsonSerializer.Deserialize(stored, PairingJson.Default.LocalPairingRequest)
                    ?? throw new InvalidDataException("Invalid local pairing request.");
                if (hpke is not null)
                {
                    if (recipientKey is not null || request.RecipientPrivateKey is null)
                        throw new InvalidDataException("Protected recipient identity is unavailable.");
                    var recipientPrivate = Convert.FromBase64String(request.RecipientPrivateKey);
                    try { recipientKey = Base64Url.EncodeToString(hpke.PublicKey(recipientPrivate)); }
                    finally { CryptographicOperations.ZeroMemory(recipientPrivate); }
                }
                if (!string.Equals(request.RecipientKey, recipientKey, StringComparison.Ordinal))
                    throw new InvalidDataException("The saved request belongs to a different recipient key.");
                scope = PairingOrigin.Parse(request.Origin, request.Vault);
                var privateKey = Convert.FromBase64String(request.PrivateKey);
                try
                {
                    key.ImportPkcs8PrivateKey(privateKey, out int consumed);
                    if (consumed != privateKey.Length || key.KeySize != 256 ||
                        key.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
                        throw new InvalidDataException("Invalid local device key.");
                }
                finally { CryptographicOperations.ZeroMemory(privateKey); }
            }

            ct.ThrowIfCancellationRequested();
            var challenge = request.Challenge;
            if (challenge is null)
            {
                challenge = await transport.BeginAsync(scope, request.Id, key, ct, recipientKey);
                ct.ThrowIfCancellationRequested();
                await save(JsonSerializer.Serialize(request with { Challenge = challenge }, PairingJson.Default.LocalPairingRequest));
            }
            else if (challenge.RequestId != request.Id)
                throw new InvalidDataException("Invalid local pairing challenge.");

            var status = await transport.ProveAsync(scope, challenge, key, ct, recipientKey);
            return new(scope, challenge, status);
        }
        finally { gate.Release(); }
    }
}
