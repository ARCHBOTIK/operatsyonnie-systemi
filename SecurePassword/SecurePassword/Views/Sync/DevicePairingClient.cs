using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecurePassword.Views.Sync;

internal sealed record PairingOrigin(Uri Uri, string Origin, Guid Vault)
{
    internal static PairingOrigin Parse(string address, Guid vault)
    {
        if (vault == Guid.Empty || !SyncServerProbe.TryParseOrigin(address, out var uri))
            throw new ArgumentException("Expected an HTTPS sync origin and a vault ID.");
        var canonical = new UriBuilder("https", uri.IdnHost, uri.IsDefaultPort ? -1 : uri.Port).Uri;
        var origin = canonical.GetLeftPart(UriPartial.Authority);
        if (origin.Length > 255 || origin.Any(c => !char.IsAscii(c)))
            throw new ArgumentException("Unsupported pairing origin.");
        return new PairingOrigin(canonical, origin, vault);
    }
}

internal sealed record PairingChallenge(int Version, string Origin, Guid Vault, Guid RequestId,
    string PublicKey, string Challenge, long ExpiresAt);

internal sealed record PairingReview(int Version, string Origin, Guid Vault, Guid RequestId,
    string PublicKey, string Challenge, long ExpiresAt, Guid OwnerDevice, string Fingerprint)
{
    internal PairingChallenge AsChallenge() => new(Version, Origin, Vault, RequestId, PublicKey, Challenge, ExpiresAt);
}

internal sealed record PairingResponse(int Version, Guid Vault, Guid RequestId, string State, long ExpiresAt);
internal sealed record PairingChallengeRequest(int Version, string Origin, Guid Vault, Guid RequestId, string PublicKey);
internal sealed record PairingProofRequest(int Version, string Origin, Guid Vault, Guid RequestId, string Signature);
internal sealed record PairingReviewRequest(int Version, string Origin, Guid Vault, Guid RequestId, string Fingerprint);
internal sealed record PairingDecisionRequest(int Version, string Origin, Guid Vault, Guid RequestId,
    string Fingerprint, string Decision, string Signature);
internal sealed record LocalPairingRequest(string Origin, Guid Vault, Guid Id, string PrivateKey, PairingChallenge? Challenge);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)]
[JsonSerializable(typeof(PairingChallenge))]
[JsonSerializable(typeof(PairingReview))]
[JsonSerializable(typeof(PairingResponse))]
[JsonSerializable(typeof(PairingChallengeRequest))]
[JsonSerializable(typeof(PairingProofRequest))]
[JsonSerializable(typeof(PairingReviewRequest))]
[JsonSerializable(typeof(PairingDecisionRequest))]
[JsonSerializable(typeof(LocalPairingRequest))]
internal sealed partial class PairingJson : JsonSerializerContext { }

internal sealed class PairingHttpException(HttpStatusCode status) : IOException("The pairing request was rejected.")
{
    internal HttpStatusCode Status { get; } = status;
}

// Approval is informational until authenticated key delivery and activation are available.
internal sealed class DevicePairingClient(HttpClient client, string clientVersion)
{
    internal static DevicePairingClient Default { get; } = new(SyncServerProbe.CreateClient(),
        typeof(DevicePairingClient).Assembly.GetName().Version!.ToString(3));

    internal static string PublicKey(ECDsa key) => Base64Url.EncodeToString(key.ExportSubjectPublicKeyInfo());

    internal static string Fingerprint(string publicKey) =>
        Convert.ToHexStringLower(SHA256.HashData(Base64Url.DecodeFromChars(publicKey)));

    internal async Task<PairingChallenge> BeginAsync(PairingOrigin scope, Guid request, ECDsa key, CancellationToken ct)
    {
        if (request == Guid.Empty) throw new ArgumentException("Expected a request ID.");
        var publicKey = PublicKey(key);
        var response = await SendAsync<PairingChallenge>(scope, "challenge",
            new PairingChallengeRequest(1, scope.Origin, scope.Vault, request, publicKey), null, ct);
        CheckChallenge(scope, request, response);
        if (!string.Equals(response.PublicKey, publicKey, StringComparison.Ordinal))
            throw new InvalidDataException("Pairing challenge changed the device key.");
        return response;
    }

    internal async Task<PairingResponse> ProveAsync(PairingOrigin scope, PairingChallenge challenge,
        ECDsa key, CancellationToken ct)
    {
        CheckChallenge(scope, challenge.RequestId, challenge);
        if (!string.Equals(challenge.PublicKey, PublicKey(key), StringComparison.Ordinal))
            throw new InvalidDataException("Pairing challenge belongs to another device.");
        var signature = Sign(key, "receiver-proof", challenge);
        var response = await SendAsync<PairingResponse>(scope, "proof",
            new PairingProofRequest(1, scope.Origin, scope.Vault, challenge.RequestId, signature), null, ct);
        return CheckState(challenge, response);
    }

    internal async Task<PairingReview> ReviewAsync(PairingOrigin scope, Guid request, string fingerprint,
        string ownerToken, CancellationToken ct)
    {
        var review = await SendAsync<PairingReview>(scope, "review",
            new PairingReviewRequest(1, scope.Origin, scope.Vault, request, fingerprint), ownerToken, ct);
        CheckReview(scope, request, fingerprint, review);
        return review;
    }

    internal async Task<PairingResponse> DecideAsync(PairingOrigin scope, Guid request, string confirmedFingerprint,
        PairingReview review, bool approve, ECDsa ownerKey, string ownerToken, CancellationToken ct)
    {
        CheckReview(scope, request, confirmedFingerprint, review);
        var decision = approve ? "approve" : "cancel";
        var signature = Sign(ownerKey, "owner-" + decision, review.AsChallenge(), review.OwnerDevice.ToString("D"));
        var response = await SendAsync<PairingResponse>(scope, "decision",
            new PairingDecisionRequest(1, scope.Origin, scope.Vault, request, confirmedFingerprint, decision, signature), ownerToken, ct);
        return CheckState(review.AsChallenge(), response);
    }

    private static void CheckReview(PairingOrigin scope, Guid request, string confirmedFingerprint, PairingReview review)
    {
        CheckChallenge(scope, request, review.AsChallenge());
        if (review.OwnerDevice == Guid.Empty || !string.Equals(review.Fingerprint, confirmedFingerprint, StringComparison.Ordinal)
            || !string.Equals(Fingerprint(review.PublicKey), confirmedFingerprint, StringComparison.Ordinal))
            throw new InvalidDataException("Pairing review does not match the confirmed fingerprint.");
    }

    private static void CheckChallenge(PairingOrigin scope, Guid request, PairingChallenge challenge)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        if (challenge.Version != 1 || request == Guid.Empty || challenge.RequestId != request ||
            challenge.Vault != scope.Vault || !string.Equals(challenge.Origin, scope.Origin, StringComparison.Ordinal) ||
            !Encoded(challenge.Challenge, 32) || !Encoded(challenge.PublicKey, 91) ||
            challenge.ExpiresAt <= now || challenge.ExpiresAt - now > 7 * 60_000)
            throw new InvalidDataException("Pairing challenge is invalid or has expired.");
    }

    private static bool Encoded(string value, int bytes) => value is not null &&
        Base64Url.IsValid(value, out int decoded) && decoded == bytes &&
        string.Equals(value, Base64Url.EncodeToString(Base64Url.DecodeFromChars(value)), StringComparison.Ordinal);

    private static PairingResponse CheckState(PairingChallenge challenge, PairingResponse response)
    {
        if (response.Version != 1 || response.RequestId != challenge.RequestId || response.Vault != challenge.Vault ||
            response.ExpiresAt != challenge.ExpiresAt || response.State is not ("pending_approval" or "approval_recorded" or "unavailable"))
            throw new InvalidDataException("Pairing status does not match the request.");
        return response;
    }

    private static string Sign(ECDsa key, string purpose, PairingChallenge value, string owner = "")
    {
        var fields = new[] { "SecurePassword device pairing", purpose, "1", value.Origin, value.Vault.ToString("D"),
            value.RequestId.ToString("D"), value.PublicKey, value.Challenge,
            value.ExpiresAt.ToString(CultureInfo.InvariantCulture), owner };
        var transcript = Encoding.ASCII.GetBytes(string.Join('\n', fields));
        return Base64Url.EncodeToString(key.SignData(transcript, HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    }

    private async Task<T> SendAsync<T>(PairingOrigin scope, string action, object data, string? token, CancellationToken ct)
        where T : class
    {
        if (!SyncServerProbe.TryParseClientVersion(clientVersion, out _))
            throw new InvalidDataException("Expected a three-component client version.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(12));
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(scope.Uri, "/sync/v1/pairing/" + action))
        {
            Content = JsonContent.Create(data, PairingJson.Default.GetTypeInfo(data.GetType())!),
        };
        request.Headers.Add("X-SecurePassword-Client-Version", clientVersion);
        if (token is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
        if (response.StatusCode != HttpStatusCode.OK) throw new PairingHttpException(response.StatusCode);
        using var document = await SyncServerProbe.ReadBoundedJsonAsync(response, timeout.Token);
        return document?.RootElement.Deserialize(typeof(T), PairingJson.Default) as T
            ?? throw new InvalidDataException("Invalid pairing response.");
    }
}
