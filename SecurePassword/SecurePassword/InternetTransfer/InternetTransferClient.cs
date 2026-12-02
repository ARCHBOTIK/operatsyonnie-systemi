using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SecurePassword;

public sealed class InternetTransferClient
{
    public const int MaximumPlaintextBytes = 256 * 1024;
    public const int MaximumSnapshotBytes = 8 * 1024 * 1024;
    private const byte SingleVersion = 1;
    private const byte SnapshotVersion = 2;
    private const int Overhead = 1 + 12 + 16;
    private readonly HttpClient _http;
    private readonly Uri _origin;

    public InternetTransferClient(HttpClient http, Uri origin)
    {
        if (!IsRelayOrigin(origin))
            throw new ArgumentException("A plain HTTPS relay origin is required.");
        _http = http;
        _origin = origin;
    }

    public static bool IsRelayOrigin(Uri? origin) =>
        origin is { IsAbsoluteUri: true, Scheme: "https", AbsolutePath: "/", Query.Length: 0,
            Fragment.Length: 0, UserInfo.Length: 0 } && !string.IsNullOrEmpty(origin.Host);

    public static bool IsTransferCode(string? code) => TrySplit(code, out _, out _, out _, out _);
    internal static bool IsSnapshotCode(string? code) =>
        TrySplit(code, out byte version, out _, out _, out _) && version == SnapshotVersion;

    public Task<string> UploadAsync(byte[] plaintext, CancellationToken token) =>
        UploadAsync(plaintext, SingleVersion, token);

    internal Task<string> UploadSnapshotAsync(byte[] plaintext, CancellationToken token) =>
        UploadAsync(plaintext, SnapshotVersion, token);

    private async Task<string> UploadAsync(byte[] plaintext, byte version, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (plaintext.Length == 0 || plaintext.Length > MaximumSize(version))
            throw new InvalidDataException("Transfer has an unsupported size.");

        string id = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        byte[] claim = RandomNumberGenerator.GetBytes(32);
        byte[] key = RandomNumberGenerator.GetBytes(32);
        try
        {
            byte[] envelope = Seal(plaintext, id, key, version);
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_origin, "/api/v1/transfers"))
            {
                Content = JsonContent.Create(new TransferUpload(id, Convert.ToHexStringLower(SHA256.HashData(claim)),
                    Convert.ToBase64String(envelope)), InternetTransferJson.Default.TransferUpload)
            };
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.Created)
                throw new HttpRequestException("Relay rejected the transfer.", null, response.StatusCode);
            return $"sp{version}.{id}.{Convert.ToHexStringLower(claim)}.{Convert.ToHexStringLower(key)}";
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(claim);
        }
    }

    // Do not retry a claim automatically: a response lost after the relay consumes it requires a fresh send.
    public async Task<byte[]> ClaimAsync(string code, CancellationToken token)
    {
        if (!TrySplit(code, out byte version, out var id, out var claim, out var keyText))
            throw new FormatException("Invalid transfer code.");

        byte[] key = Convert.FromHexString(keyText);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_origin, $"/api/v1/transfers/{id}/claim"));
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", claim);
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK)
                throw new HttpRequestException("Transfer unavailable.", null, response.StatusCode);
            int maxPlaintext = MaximumSize(version);
            int maxResponse = ((maxPlaintext + Overhead + 2) / 3) * 4 + 128;
            long? contentLength = response.Content.Headers.ContentLength;
            if (contentLength > maxResponse)
                throw new InvalidDataException("Transfer response too large.");

            await using var stream = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
            // The common case allocates only the actual announced length + a sentinel byte.
            byte[] body = new byte[(contentLength is > 0 ? checked((int)contentLength.Value) : maxResponse) + 1];
            int read = await stream.ReadAtLeastAsync(body, body.Length, false, token).ConfigureAwait(false);
            if (read > maxResponse || (contentLength is not null && read != contentLength))
                throw new InvalidDataException("Transfer response too large.");
            using JsonDocument doc = JsonDocument.Parse(body.AsMemory(0, read), new JsonDocumentOptions { MaxDepth = 4 });
            if (doc.RootElement.ValueKind != JsonValueKind.Object ||
                !doc.RootElement.TryGetProperty("envelope", out var property) ||
                property.ValueKind != JsonValueKind.String || !property.TryGetBytesFromBase64(out var envelope) ||
                envelope.Length <= Overhead || envelope.Length > maxPlaintext + Overhead)
                throw new InvalidDataException("Invalid transfer envelope.");

            return Open(envelope, id, key, version);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static bool TrySplit(string? code, out byte version, out string id, out string claim, out string key)
    {
        version = 0;
        id = claim = key = "";
        if (code is null || code.Length != 166 ||
            !(code.StartsWith("sp1.", StringComparison.Ordinal) || code.StartsWith("sp2.", StringComparison.Ordinal)) ||
            code[36] != '.' || code[101] != '.' ||
            !LowerHex(code.AsSpan(4, 32)) || !LowerHex(code.AsSpan(37, 64)) || !LowerHex(code.AsSpan(102, 64)))
            return false;
        version = (byte)(code[2] - '0');
        id = code[4..36];
        claim = code[37..101];
        key = code[102..166];
        return true;
    }

    private static bool LowerHex(ReadOnlySpan<char> value)
    {
        foreach (char c in value)
            if (c is not (>= '0' and <= '9') and not (>= 'a' and <= 'f'))
                return false;
        return true;
    }

    private static byte[] Seal(byte[] plaintext, string id, byte[] key, byte version)
    {
        byte[] data = new byte[plaintext.Length + Overhead];
        data[0] = version;
        RandomNumberGenerator.Fill(data.AsSpan(1, 12));
        using var gcm = new AesGcm(key, 16);
        gcm.Encrypt(data.AsSpan(1, 12), plaintext, data.AsSpan(Overhead), data.AsSpan(13, 16), Aad(id, version));
        return data;
    }

    private static byte[] Open(byte[] data, string id, byte[] key, byte version)
    {
        if (data[0] != version)
            throw new InvalidDataException("Unsupported transfer protocol.");
        byte[] plaintext = new byte[data.Length - Overhead];
        try
        {
            using var gcm = new AesGcm(key, 16);
            gcm.Decrypt(data.AsSpan(1, 12), data.AsSpan(Overhead), data.AsSpan(13, 16), plaintext, Aad(id, version));
            return plaintext;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
    }

    private static int MaximumSize(byte version) => version == SnapshotVersion ? MaximumSnapshotBytes : MaximumPlaintextBytes;
    private static byte[] Aad(string id, byte version) => Encoding.ASCII.GetBytes(
        (version == SnapshotVersion ? "VaultPass/InternetTransfer/2:" : "VaultPass/InternetTransfer/1:") + id);
}
