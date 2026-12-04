using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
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
        catch (Exception exception) when (exception is HttpRequestException or IOException)
        {
            return new(ServerProbeStatus.Unavailable);
        }
    }

    private async Task<JsonDocument?> ReadJsonAsync(Uri url, CancellationToken cancellationToken)
    {
        using var response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        return await ReadBoundedJsonAsync(response, cancellationToken);
    }

    internal static async Task<JsonDocument?> ReadBoundedJsonAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (response.StatusCode != HttpStatusCode.OK ||
            !string.Equals(response.Content.Headers.ContentType?.MediaType, "application/json", StringComparison.OrdinalIgnoreCase) ||
            response.Content.Headers.ContentLength > MaxReplyBytes)
            return null;

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        var buffer = new byte[MaxReplyBytes + 1];
        int size = await stream.ReadAtLeastAsync(buffer, buffer.Length, false, cancellationToken);
        if (size > MaxReplyBytes)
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

    internal static HttpClient CreateClient()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(5),
        };
        handler.SslOptions.CertificateChainPolicy = new X509ChainPolicy
        {
            DisableCertificateDownloads = true,
            RevocationMode = X509RevocationMode.Offline,
            RevocationFlag = X509RevocationFlag.ExcludeRoot,
        };
        handler.SslOptions.CertificateChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        return new HttpClient(handler);
    }
}
