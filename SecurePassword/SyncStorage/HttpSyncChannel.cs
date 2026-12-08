using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace SecurePassword.SyncStorage;

/// <summary>HTTP transport for an already enrolled device. Does not issue keys or activate a vault.</summary>
public sealed class HttpSyncChannel : ISyncChannel, IDisposable
{
    private const int MaxBodyBytes = 4 * 1024 * 1024;
    private readonly HttpClient client;
    private readonly Func<CancellationToken, Task<string>> credential;
    private readonly string clientVersion;
    public SyncScope Scope { get; }
    public uint KeyEpoch { get; }

    public HttpSyncChannel(SyncScope scope, uint keyEpoch, string clientVersion,
        Func<CancellationToken, Task<string>> credential)
        : this(scope, keyEpoch, clientVersion, credential, null) { }

    // A caller-supplied client is available only to isolated tests. Ordinary
    // clients always use the HTTPS handler below, without redirects or proxies.
    internal HttpSyncChannel(SyncScope scope, uint keyEpoch, string clientVersion,
        Func<CancellationToken, Task<string>> credential, HttpClient? testClient)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(credential);
        if (scope.Origin is not { IsAbsoluteUri: true } origin ||
            (origin.Scheme != Uri.UriSchemeHttps &&
                !(testClient is not null && origin.Scheme == Uri.UriSchemeHttp && origin.IsLoopback)) ||
            origin.UserInfo.Length != 0 || origin.AbsolutePath != "/" || origin.Query.Length != 0 ||
            origin.Fragment.Length != 0 || origin.Port is < 1 or > 65535 ||
            scope.Vault == Guid.Empty || scope.Device == Guid.Empty ||
            keyEpoch is 0 or > int.MaxValue)
            throw new ArgumentException("Expected an enrolled device scope and epoch.");
        if (clientVersion is null || clientVersion.Split('.') is not { Length: 3 } parts ||
            parts.Any(p => p.Length is < 1 or > 6 || !p.All(char.IsAsciiDigit)))
            throw new ArgumentException("Expected a three-part client version.", nameof(clientVersion));
        (Scope, KeyEpoch, this.clientVersion, this.credential) = (scope, keyEpoch, clientVersion, credential);
        client = testClient ?? SyncHttpTransport.CreateClient();
    }

    public async Task<SyncPushReceipt> SendAsync(PendingSyncBatch batch, CancellationToken ct)
    {
        using var timeout = Deadline(ct);
        ct = timeout.Token;
        ArgumentNullException.ThrowIfNull(batch);
        if (batch.BatchId == Guid.Empty || batch.Body is not { Length: > 0 and <= MaxBodyBytes } ||
            batch.Operations is not { Length: > 0 and <= 100 } ||
            batch.Operations.Any(id => id == Guid.Empty) || batch.Operations.Distinct().Count() != batch.Operations.Length)
            throw new InvalidDataException("Invalid prepared sync batch.");
        // Check the saved request, but send its exact bytes. Never serialize a
        // retry again or change its idempotency key after a lost response.
        var body = Decode(batch.Body, SyncHttpJson.Default.SyncPushBody);
        if (body.SchemaVersion != 1 || body.Changes is null || body.Changes.Count != batch.Operations.Length)
            throw new InvalidDataException("Invalid prepared sync batch.");
        foreach (var revision in body.Changes) Validate(revision);
        if (!body.Changes.Select(r => r.OperationId).SequenceEqual(batch.Operations))
            throw new InvalidDataException("The batch does not match its saved operations.");

        using var request = await RequestAsync(HttpMethod.Post, "changes", ct, batch.BatchId);
        request.Content = new ByteArrayContent(batch.Body);
        request.Content.Headers.ContentType = new("application/json");
        using var response = await SendAsync(request, ct);
        RequireStatus(response, HttpStatusCode.OK);
        var receipt = await ReadAsync(response, 8192, SyncHttpJson.Default.SyncPushReceipt, ct);
        if (receipt.BatchId != batch.BatchId || receipt.AcceptedOperationIds is null ||
            !receipt.AcceptedOperationIds.SequenceEqual(batch.Operations))
            throw new InvalidDataException("The receipt does not match the saved sync batch.");
        return receipt;
    }

    public async Task<SyncPullPage> ReadAsync(CancellationToken ct)
    {
        using var timeout = Deadline(ct);
        ct = timeout.Token;
        using var request = await RequestAsync(HttpMethod.Get, "changes?limit=100", ct);
        using var response = await SendAsync(request, ct);
        RequireStatus(response, HttpStatusCode.OK);
        var page = await ReadAsync(response, MaxBodyBytes, SyncHttpJson.Default.SyncPullPage, ct);
        if (page.SchemaVersion != 1 || page.Changes is null || page.Changes.Length > 100 ||
            !ValidCursor(page.Cursor) || page.HasMore && page.Changes.Length == 0)
            throw new InvalidDataException("Invalid sync page.");
        foreach (var revision in page.Changes) Validate(revision);
        return page;
    }

    public async Task<AcknowledgementResult> AcknowledgeAsync(PendingSyncAcknowledgement pending, CancellationToken ct)
    {
        using var timeout = Deadline(ct);
        ct = timeout.Token;
        ArgumentNullException.ThrowIfNull(pending);
        if (pending.IdempotencyKey == Guid.Empty || !ValidCursor(pending.Cursor))
            throw new InvalidDataException("Invalid saved acknowledgement.");
        using var request = await RequestAsync(HttpMethod.Post, "acknowledgements", ct, pending.IdempotencyKey);
        request.Content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(
            new SyncAcknowledgementBody(pending.Cursor), SyncHttpJson.Default.SyncAcknowledgementBody));
        request.Content.Headers.ContentType = new("application/json");
        using var response = await SendAsync(request, ct);
        if (response.StatusCode == HttpStatusCode.NoContent) return AcknowledgementResult.Committed;
        if (response.StatusCode == HttpStatusCode.Gone)
        {
            var problem = await ReadAsync(response, 4096, SyncHttpJson.Default.SyncHttpProblem, ct);
            if (problem.Status == 410 && problem.Code == "cursor_expired") return AcknowledgementResult.CursorExpired;
        }
        RequireStatus(response, HttpStatusCode.NoContent);
        throw new InvalidDataException("Invalid acknowledgement response.");
    }

    private async Task<HttpRequestMessage> RequestAsync(HttpMethod method, string target, CancellationToken ct, Guid? id = null)
    {
        ct.ThrowIfCancellationRequested();
        var token = await credential(ct);
        ct.ThrowIfCancellationRequested();
        if (token is not { Length: > 0 and <= 1024 } ||
            token.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('_' or '.' or '~' or '-')))
            throw new InvalidDataException("The device credential is unavailable.");
        var request = new HttpRequestMessage(method, new Uri(Scope.Origin, $"/sync/v1/vaults/{Scope.Vault:D}/{target}"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Add("X-SecurePassword-Client-Version", clientVersion);
        if (id is not null) request.Headers.Add("Idempotency-Key", id.Value.ToString("D"));
        return request;
    }

    private Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
        client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);

    private static void RequireStatus(HttpResponseMessage response, HttpStatusCode expected)
    {
        if (response.StatusCode == expected) return;
        // Keep server bodies, tokens, addresses and record identifiers out of exception text.
        throw new HttpRequestException("The Sync API rejected the request.", null, response.StatusCode);
    }

    private void Validate(SyncRevision revision)
    {
        SyncJournal.Validate(revision);
        if (revision.KeyEpoch != KeyEpoch) throw new InvalidDataException("The revision belongs to a different key epoch.");
    }

    private static bool ValidCursor(string? cursor) => cursor is { Length: > 0 and <= 512 } &&
        cursor.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    private static CancellationTokenSource Deadline(CancellationToken ct)
    {
        var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        return timeout;
    }

    private static async Task<T> ReadAsync<T>(HttpResponseMessage response, int limit, JsonTypeInfo<T> type, CancellationToken ct)
    {
        if (response.Content.Headers.ContentType?.MediaType != "application/json" ||
            response.Content.Headers.ContentLength > limit || response.Content.Headers.ContentEncoding.Count != 0)
            throw new InvalidDataException("Unsupported Sync API response.");
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        var bytes = new byte[limit + 1];
        int size = await stream.ReadAtLeastAsync(bytes, bytes.Length, false, ct);
        if (size > limit) throw new InvalidDataException("The Sync API response exceeds the size limit.");
        return Decode(bytes.AsSpan(0, size), type);
    }

    private static T Decode<T>(ReadOnlySpan<byte> bytes, JsonTypeInfo<T> type)
    {
        try { return JsonSerializer.Deserialize(bytes, type) ?? throw new InvalidDataException("Missing Sync API response."); }
        catch (JsonException) { throw new InvalidDataException("Malformed Sync API response."); }
    }

    public void Dispose() => client.Dispose();
}

/// <summary>The same TLS policy is used for discovery, pairing and encrypted sync traffic.</summary>
public static class SyncHttpTransport
{
    public static HttpClient CreateClient()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false, UseCookies = false, UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(5),
        };
        handler.SslOptions.CertificateChainPolicy = new X509ChainPolicy
        {
            DisableCertificateDownloads = true,
            RevocationMode = X509RevocationMode.Offline,
            RevocationFlag = X509RevocationFlag.ExcludeRoot,
        };
        handler.SslOptions.CertificateChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
    }
}

internal sealed record SyncAcknowledgementBody(string Cursor);
internal sealed record SyncHttpProblem(string Type, int Status, string Code, string Title);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true)]
[JsonSerializable(typeof(SyncPushBody))]
[JsonSerializable(typeof(SyncPushReceipt))]
[JsonSerializable(typeof(SyncPullPage))]
[JsonSerializable(typeof(SyncAcknowledgementBody))]
[JsonSerializable(typeof(SyncHttpProblem))]
internal sealed partial class SyncHttpJson : JsonSerializerContext { }
