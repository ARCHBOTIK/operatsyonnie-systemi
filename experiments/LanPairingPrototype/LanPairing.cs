using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

internal static class LanPairing
{
    internal static Uri ParseManualAddress(string input)
    {
        if (!Uri.TryCreate(input, UriKind.Absolute, out var uri)
            || uri.Scheme != "https" || uri.UserInfo.Length != 0 || uri.AbsolutePath != "/"
            || uri.Query.Length != 0 || uri.Fragment.Length != 0
            || uri.HostNameType != UriHostNameType.IPv4 || !IPAddress.TryParse(uri.Host, out var ip)
            || !input.StartsWith("https://" + ip, StringComparison.Ordinal)
            || uri.Port is < 1 or > 65535)
            throw new ArgumentException("Expected a private IPv4 HTTPS server address.");

        var b = ip.GetAddressBytes();
        if (!(b[0] == 10 || b[0] == 172 && b[1] >= 16 && b[1] <= 31 || b[0] == 192 && b[1] == 168))
            throw new ArgumentException("Address is not in an allowed LAN range.");
        // Require conventional dotted decimal, not alternative numeric interpretations.
        var authority = input["https://".Length..].TrimEnd('/');
        if (authority != ip.ToString() && authority != $"{ip}:{uri.Port}")
            throw new ArgumentException("Unsupported address representation.");
        return uri;
    }

    internal static X509ChainPolicy TrustLocalRoot(X509Certificate2 root)
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
            DisableCertificateDownloads = true
        };
        policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1")); // server authentication
        policy.CustomTrustStore.Add(root);
        return policy;
    }

    internal static byte[] Fingerprint(X509Certificate2 cert) =>
        SHA256.HashData(cert.PublicKey.ExportSubjectPublicKeyInfo());

    internal static bool MatchesApprovedIdentity(X509Certificate? cert, SslPolicyErrors errors,
        ReadOnlySpan<byte> approvedPin)
    {
        if (cert is not X509Certificate2 leaf || errors != SslPolicyErrors.None || approvedPin.Length != 32)
            return false;
        return CryptographicOperations.FixedTimeEquals(Fingerprint(leaf), approvedPin);
    }

    // Payload is parsed only after a trusted local handoff; network discovery may not call this.
    internal static (Uri Server, byte[] Pin) ParseApprovedInvitation(string address, string hexPin, bool approved)
    {
        if (!approved || hexPin.Length != 64 || !hexPin.All(Uri.IsHexDigit))
            throw new ArgumentException("Server and fingerprint must be explicitly confirmed.");
        return (ParseManualAddress(address), Convert.FromHexString(hexPin));
    }
}
