using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security;

internal sealed record LanRoute(string LinkId, NetworkInterfaceType Type, bool IsUp, bool Direct,
    long InterfaceIndex, IPAddress Source, int PrefixLength);

// A platform adapter must verify the live route and enforce the chosen interface at dial time.
// Merely obtaining an interface inventory or binding to a source IP is not enough.
internal interface ILanDialer
{
    ValueTask<Stream> DialVerifiedLinkAsync(IPAddress address, int port, string approvedLink,
        Func<LanRoute, bool> authorize, CancellationToken cancellationToken);
}

internal sealed class LanOnly
{
    private readonly IPAddress address;
    private readonly int port;
    private readonly string link;

    internal LanOnly(string literal, int port, string link, bool confirmed)
    {
        if (!confirmed || string.IsNullOrWhiteSpace(link) || port is < 1 or > 65535
            || !IPAddress.TryParse(literal, out var ip) || ip.ToString() != literal || !IsLan(ip))
            throw new SecurityException("Confirm a canonical LAN address, port and physical link.");
        (address, this.port, this.link) = (ip, port, link);
    }

    private static bool IsLan(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) return false;
        var b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            return ip.IsIPv6LinkLocal ? ip.ScopeId > 0 : (b[0] is 0xfc or 0xfd) && ip.ScopeId == 0;
        return b[0] == 10 || b[0] == 172 && b[1] is >=16 and <=31 || b[0] == 192 && b[1] == 168;
    }

    internal bool Authorizes(LanRoute route)
    {
        if (route.LinkId != link || !route.IsUp || !route.Direct || route.InterfaceIndex <= 0
            || route.Type is not (NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211)
            || address.AddressFamily != route.Source.AddressFamily || !IsLan(route.Source))
            return false;
        if (address.AddressFamily == AddressFamily.InterNetworkV6
            && (address.IsIPv6LinkLocal != route.Source.IsIPv6LinkLocal
                || address.IsIPv6LinkLocal && (address.ScopeId != route.InterfaceIndex || route.Source.ScopeId != route.InterfaceIndex)))
            return false;

        var target = address.GetAddressBytes();
        var source = route.Source.GetAddressBytes();
        int prefix = route.PrefixLength;
        if (prefix < (target.Length == 4 ? 8 : 7) || prefix >= target.Length * 8
            || target.AsSpan().SequenceEqual(source)) return false;
        bool allZero = true, allOne = true;
        for (int bit = 0; bit < target.Length * 8; bit++)
        {
            int mask = 1 << (7 - (bit % 8));
            int a = target[bit / 8] & mask;
            if (bit < prefix)
            {
                if (a != (source[bit / 8] & mask)) return false;
            }
            else
            {
                allZero &= a == 0;
                allOne &= a != 0;
            }
        }
        // Exclude IPv4 network and broadcast addresses on ordinary multi-host subnets.
        return target.Length != 4 || prefix == 31 || !allZero && !allOne;
    }

    internal ValueTask<Stream> ConnectAsync(string host, int requestedPort, ILanDialer dialer, CancellationToken ct)
    {
        // .NET can omit the zone from the URI host. Only the pre-approved scoped IP is dialed.
        if (ct.IsCancellationRequested) return ValueTask.FromCanceled<Stream>(ct);
        if (!IPAddress.TryParse(host.Trim('[', ']'), out var requested) ||
            !requested.GetAddressBytes().AsSpan().SequenceEqual(address.GetAddressBytes()) || requestedPort != port
            || (requested.AddressFamily == AddressFamily.InterNetworkV6 && requested.ScopeId != 0
                && requested.ScopeId != address.ScopeId))
            throw new SecurityException("Endpoint differs from the approved LAN address.");
        return dialer.DialVerifiedLinkAsync(address, port, link, Authorizes, ct);
    }

    internal SocketsHttpHandler CreateHandler(ILanDialer dialer, System.Security.Cryptography.X509Certificates.X509Certificate2 root, ReadOnlySpan<byte> pin)
    {
        if (pin.Length != 32) throw new SecurityException("A confirmed SHA-256 pin is required.");
        var approvedPin = pin.ToArray();
        var tls = new SslClientAuthenticationOptions
        {
            CertificateChainPolicy = LanPairing.TrustLocalRoot(root),
            RemoteCertificateValidationCallback = (_, cert, _, errors) =>
                LanPairing.MatchesApprovedIdentity(cert, errors, approvedPin)
        };
        return new SocketsHttpHandler
        {
            ConnectCallback = (ctx, ct) => ConnectAsync(ctx.DnsEndPoint.Host, ctx.DnsEndPoint.Port, dialer, ct),
            AllowAutoRedirect = false, UseProxy = false, UseCookies = false,
            PooledConnectionLifetime = TimeSpan.Zero, SslOptions = tls
        };
    }

    internal static HttpRequestMessage Request(HttpMethod method, Uri uri)
    {
        if (uri.Scheme != "https" || uri.UserInfo.Length != 0)
            throw new SecurityException("LAN requests must use HTTPS without URL credentials.");
        var request = new HttpRequestMessage(method, uri) { Version = HttpVersion.Version11, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
        request.Headers.ConnectionClose = true;
        return request;
    }
}
