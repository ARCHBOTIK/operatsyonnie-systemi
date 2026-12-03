using System.Net;
using System.Net.NetworkInformation;
using System.Security;
using System.Security.Cryptography.X509Certificates;

internal static class LanOnlyChecks
{
    internal static async Task Run(X509Certificate2 root, byte[] pin)
    {
        var route = new LanRoute("wifi", NetworkInterfaceType.Wireless80211, true, true, 7,
            IPAddress.Parse("192.168.10.3"), 24);
        var strict = new LanOnly("192.168.10.2", 8443, "wifi", confirmed: true);
        Check(strict.Authorizes(route), "same-link IPv4");
        Check(!strict.Authorizes(route with { Type = NetworkInterfaceType.Tunnel }), "reject VPN");
        Check(!strict.Authorizes(route with { Type = NetworkInterfaceType.Ppp }), "reject PPP");
        Check(!strict.Authorizes(route with { Direct = false }), "reject gateway");
        Check(!strict.Authorizes(route with { IsUp = false }), "reject down link");
        Check(!strict.Authorizes(route with { LinkId = "other" }), "reject different link");
        Check(!strict.Authorizes(route with { Source = IPAddress.Parse("192.168.11.3") }), "reject off-link private target");
        Check(!new LanOnly("192.168.10.255",8443,"wifi",true).Authorizes(route), "reject IPv4 broadcast");
        Check(!new LanOnly("192.168.10.0",8443,"wifi",true).Authorizes(route), "reject IPv4 network");
        foreach (var ip in new[] { "example.org", "8.8.8.8", "192.168.010.002", "127.0.0.1",
            "::1", "::ffff:192.168.10.2", "fe80::2", "2001:4860::2", "100.64.0.1", "ff02::1%7" })
            await Deny(() => { _ = new LanOnly(ip,8443,"wifi",true); return Task.CompletedTask; }, "reject " + ip);
        await Deny(() => { _ = new LanOnly("192.168.10.2",8443,"wifi",false); return Task.CompletedTask; }, "require explicit confirmation");

        var v6 = new LanOnly("fe80::2%7",8443,"wifi",true);
        var v6Route = route with { Source = IPAddress.Parse("fe80::3%7"), PrefixLength = 64 };
        var ula = new LanOnly("fd12:3456:789a::2",8443,"wifi",true);
        Check(ula.Authorizes(v6Route with { Source = IPAddress.Parse("fd12:3456:789a::3") }), "same-link ULA");
        Check(v6.Authorizes(v6Route), "correct IPv6 link-local zone");
        Check(!v6.Authorizes(v6Route with { InterfaceIndex = 8 }), "wrong IPv6 zone");

        var dialer = new Fixture(route);
        await Deny(async () => { using var stream = await strict.ConnectAsync("cloud.example",8443,dialer,default); }, "no DNS or cloud fallback");
        await Deny(async () => { using var stream = await strict.ConnectAsync("192.168.10.2",443,dialer,default); }, "no port fallback");
        Check(dialer.Attempts == 0, "denied destinations never reach socket adapter");
        using (await strict.ConnectAsync("192.168.10.2",8443,dialer,default)) { }
        Check(dialer.Attempts == 1, "approved endpoint dials only the fixed literal");
        dialer.Current = route with { Direct = false };
        await Deny(async () => { using var stream = await strict.ConnectAsync("192.168.10.2",8443,dialer,default); }, "revalidate route before every dial");
        Check(dialer.Attempts == 1, "route loss raises error without socket attempt");
        using var handler = strict.CreateHandler(dialer, root, pin);
        using var request = LanOnly.Request(HttpMethod.Get, new Uri("https://192.168.10.2:8443/sync/v1/changes"));
        Check(!handler.UseProxy && !handler.AllowAutoRedirect && !handler.UseCookies
            && handler.PooledConnectionLifetime == TimeSpan.Zero && request.Headers.ConnectionClose == true
            && request.VersionPolicy == HttpVersionPolicy.RequestVersionExact, "connection has no proxy, redirect, reuse or HTTP/3");
    }

    private sealed class Fixture(LanRoute route) : ILanDialer
    {
        internal LanRoute Current = route;
        internal int Attempts;
        public ValueTask<Stream> DialVerifiedLinkAsync(IPAddress address, int port, string link,
            Func<LanRoute, bool> authorize, CancellationToken ct)
        {
            if (!authorize(Current)) throw new SecurityException("Route not approved.");
            if (!address.Equals(IPAddress.Parse("192.168.10.2")) || port != 8443 || link != "wifi")
                throw new InvalidOperationException("Unexpected network destination");
            Attempts++;
            return ValueTask.FromResult<Stream>(new MemoryStream());
        }
    }

    private static async Task Deny(Func<Task> action, string label)
    {
        try { await action(); } catch (SecurityException) { Console.WriteLine("LAN PASS " + label); return; }
        throw new InvalidOperationException(label);
    }

    private static void Check(bool condition, string label)
    {
        if (!condition) throw new InvalidOperationException(label);
        Console.WriteLine("LAN PASS " + label);
    }
}
