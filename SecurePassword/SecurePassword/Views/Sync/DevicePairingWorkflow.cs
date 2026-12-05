using System.Security.Cryptography;
using System.Text.Json;

namespace SecurePassword.Views.Sync;

internal sealed record DevicePairingProgress(PairingOrigin Scope, PairingChallenge Challenge, PairingResponse Status);

// Store one pending receiver identity in the platform's protected storage. An explicit
// new request replaces it. Losing the response to the first POST keeps the same request ID.
internal sealed class DevicePairingWorkflow(DevicePairingClient transport, Func<Task<string?>> read, Func<string, Task> save)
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
                try { request = new(scope.Origin, scope.Vault, Guid.NewGuid(), Convert.ToBase64String(privateKey), null, recipientKey); }
                finally { CryptographicOperations.ZeroMemory(privateKey); }
                ct.ThrowIfCancellationRequested();
                await save(JsonSerializer.Serialize(request, PairingJson.Default.LocalPairingRequest));
            }
            else
            {
                var stored = await read();
                if (stored is null) return null;
                request = JsonSerializer.Deserialize(stored, PairingJson.Default.LocalPairingRequest)
                    ?? throw new InvalidDataException("Invalid local pairing request.");
                if (!string.Equals(request.RecipientKey, recipientKey, StringComparison.Ordinal))
                    throw new InvalidDataException("The saved request belongs to a different recipient key.");
                scope = PairingOrigin.Parse(request.Origin, request.Vault);
                var privateKey = Convert.FromBase64String(request.PrivateKey);
                try
                {
                    key.ImportPkcs8PrivateKey(privateKey, out int consumed);
                    if (consumed != privateKey.Length || key.KeySize != 256)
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
