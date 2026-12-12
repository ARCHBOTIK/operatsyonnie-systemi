using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecurePassword.SyncStorage;

internal sealed record NonceAdvanceRequest(Guid Vault, uint Epoch, string KeyId, uint Writer, uint Budget, uint ExpectedCounter);
internal sealed record NonceAdvanceReply(string AuthorityId, Guid Vault, uint Epoch, string KeyId, uint Writer, uint Budget, uint Counter);
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)]
[JsonSerializable(typeof(NonceAdvanceRequest))]
[JsonSerializable(typeof(NonceAdvanceReply))]
internal sealed partial class NonceAnchorJson : JsonSerializerContext { }

// Synchronous adapter to the existing ledger contract. Invoke from a worker,
// never the UI thread. The origin/pin come from trusted authority configuration,
// not the sync server, enrollment reply, backup or request body.
internal sealed class HttpNonceReservationAnchor : INonceReservationAnchor, IDisposable
{
    private readonly HttpClient client;
    private readonly bool ownsClient;
    private readonly Uri endpoint;
    private readonly string authorityId, clientVersion;
    private readonly Func<CancellationToken, Task<string?>> credential;
    private readonly CancellationToken operationCancellation;

    internal HttpNonceReservationAnchor(Uri origin, string authorityId, string clientVersion,
        Func<CancellationToken, Task<string?>> credential, HttpClient? client = null, CancellationToken operationCancellation = default)
    {
        if (!origin.IsAbsoluteUri || origin.Scheme != "https" || origin.UserInfo.Length != 0 || origin.AbsolutePath != "/" ||
            origin.Query.Length != 0 || origin.Fragment.Length != 0 || !Guid.TryParseExact(authorityId, "D", out var parsed) || parsed == Guid.Empty ||
            !Version.TryParse(clientVersion, out var version) || version.Build < 0 || version.Revision >= 0)
            throw new ArgumentException("Expected a trusted HTTPS authority profile.");
        this.authorityId = authorityId;
        this.clientVersion = clientVersion;
        this.credential = credential;
        this.operationCancellation = operationCancellation;
        ownsClient = client is null;
        this.client = client ?? SyncHttpTransport.CreateClient();
        endpoint = new(origin, "/writers/advance");
    }

    public void Advance(NonceWriterBinding binding, uint expectedCounter)
    {
        try { AdvanceAsync(binding, expectedCounter).GetAwaiter().GetResult(); }
        catch { throw new NonceReservationUnavailableException(); }
    }

    private async Task AdvanceAsync(NonceWriterBinding binding, uint expectedCounter)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(operationCancellation);
        timeout.CancelAfter(TimeSpan.FromSeconds(12));
        var token = await credential(timeout.Token).ConfigureAwait(false);
        if (string.IsNullOrEmpty(token)) throw new NonceReservationUnavailableException();
        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Content = JsonContent.Create(new NonceAdvanceRequest(binding.Vault, binding.Epoch, binding.KeyId,
                binding.Writer, binding.Budget, expectedCounter), NonceAnchorJson.Default.NonceAdvanceRequest),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Add("X-SecurePassword-Client-Version", clientVersion);
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK || response.Content.Headers.ContentType?.MediaType != "application/json" ||
            response.Content.Headers.ContentLength > 4096) throw new NonceReservationUnavailableException();
        await using var stream = await response.Content.ReadAsStreamAsync(timeout.Token).ConfigureAwait(false);
        var buffer = new byte[4097];
        var total = 0;
        while (total < buffer.Length)
        {
            var count = await stream.ReadAsync(buffer.AsMemory(total), timeout.Token).ConfigureAwait(false);
            if (count == 0) break;
            total += count;
        }
        if (total > 4096) throw new NonceReservationUnavailableException();
        var reply = JsonSerializer.Deserialize(buffer.AsSpan(0, total), NonceAnchorJson.Default.NonceAdvanceReply);
        if (reply is null || expectedCounter == uint.MaxValue || reply.AuthorityId != authorityId || reply.Vault != binding.Vault ||
            reply.Epoch != binding.Epoch || reply.KeyId != binding.KeyId || reply.Writer != binding.Writer || reply.Budget != binding.Budget ||
            reply.Counter != expectedCounter + 1) throw new NonceReservationUnavailableException();
    }
    public void Dispose() { if (ownsClient) client.Dispose(); }
}
