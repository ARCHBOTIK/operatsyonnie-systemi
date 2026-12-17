using System.Diagnostics.CodeAnalysis;
using System.Net;
using SecurePassword.SyncStorage;
using System.Text.Json;

namespace SecurePassword.Views.Sync;

internal enum ServerProbeStatus { Ready, InvalidAddress, Unavailable, UnsupportedProtocol, TlsRejected, TimedOut }

internal readonly record struct ServerProbeResult(ServerProbeStatus Status, Version? MinimumClientVersion = null);

internal sealed class SyncServerProbe(HttpClient client)
{
    private const int MaxReplyBytes = 4096;
    internal static SyncServerProbe Default { get; } = new(CreateClient());

    internal static bool TryParseOrigin(string input, [NotNullWhen(true)] out Uri? origin)
    {
        origin = null;
        const string prefix = "https://";
        if (!input.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
            input.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) || c is '\\' or '@' or '?' or '#') ||
            !Uri.TryCreate(input, UriKind.Absolute, out var uri) ||
            uri.AbsolutePath != "/" || uri.UserInfo.Length != 0 ||
            uri.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6) ||
            uri.Port is < 1 or > 65535)
            return false;

        int slash = input.IndexOf('/', prefix.Length);
        if (slash >= 0 && slash != input.Length - 1)
            return false;

        origin = uri;
        return true;
    }

    internal async Task<ServerProbeResult> CheckAsync(string address, CancellationToken cancellationToken)
    {
        if (!TryParseOrigin(address, out var origin))
            return new(ServerProbeStatus.InvalidAddress);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(12));
        try
        {
            using var readiness = await ReadJsonAsync(new Uri(origin, "/sync/v1/readiness"), timeout.Token);
            if (readiness?.RootElement is not { ValueKind: JsonValueKind.Object } ready ||
                !ready.TryGetProperty("ok", out var ok) || ok.ValueKind != JsonValueKind.True)
                return new(ServerProbeStatus.Unavailable);

            using var capabilities = await ReadJsonAsync(new Uri(origin, "/sync/v1/capabilities"), timeout.Token);
            if (capabilities?.RootElement is not { ValueKind: JsonValueKind.Object } contract ||
                !IsVersionOne(contract, "protocolVersion") || !IsVersionOne(contract, "schemaVersion") ||
                !contract.TryGetProperty("minimumClientVersion", out var minimum) ||
                minimum.ValueKind != JsonValueKind.String ||
                !TryParseClientVersion(minimum.GetString()!, out var version))
                return new(ServerProbeStatus.UnsupportedProtocol);

            return new(ServerProbeStatus.Ready, version);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new(ServerProbeStatus.TimedOut);
        }
        catch (HttpRequestException exception) when (exception.HttpRequestError == HttpRequestError.SecureConnectionError)
        {
            return new(ServerProbeStatus.TlsRejected);
        }
        catch (Exception exception) when (exception is IOException or HttpRequestException { StatusCode: not HttpStatusCode.TooManyRequests })
        {
            return new(ServerProbeStatus.Unavailable);
        }
    }

    private async Task<JsonDocument?> ReadJsonAsync(Uri url, CancellationToken cancellationToken)
    {
        using var response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if (response.StatusCode == HttpStatusCode.TooManyRequests)
        {
            try { await HttpSyncChannel.RequireSuccessAsync(response, cancellationToken); }
            catch (HttpRequestException e) when (e.Data["RetryAfter"] is null)
            {
                throw new InvalidDataException("Unverified rate limit.", e);
            }
        }
        return await ReadBoundedJsonAsync(response, cancellationToken);
    }

    internal static async Task<JsonDocument?> ReadBoundedJsonAsync(HttpResponseMessage response, CancellationToken cancellationToken, int maxBytes = MaxReplyBytes)
    {
        if (maxBytes is < 1 or > 131072) throw new ArgumentOutOfRangeException(nameof(maxBytes));
        if (response.StatusCode != HttpStatusCode.OK ||
            !string.Equals(response.Content.Headers.ContentType?.MediaType, "application/json", StringComparison.OrdinalIgnoreCase) ||
            response.Content.Headers.ContentLength > maxBytes)
            return null;

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        var buffer = new byte[maxBytes + 1];
        int size = await stream.ReadAtLeastAsync(buffer, buffer.Length, false, cancellationToken);
        if (size > maxBytes)
            return null;

        try { return JsonDocument.Parse(buffer.AsMemory(0, size)); }
        catch (JsonException) { return null; }
    }

    private static bool IsVersionOne(JsonElement contract, string property) =>
        contract.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.Number &&
        value.TryGetInt32(out int version) && version == 1;

    internal static bool TryParseClientVersion(string input, out Version? version)
    {
        version = null;
        var components = input.Split('.');
        return components.Length == 3 && components.All(part =>
            part.Length is >= 1 and <= 6 && part.All(char.IsAsciiDigit)) &&
            Version.TryParse(input, out version);
    }

    internal static HttpClient CreateClient() => SyncHttpTransport.CreateClient();
}
