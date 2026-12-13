using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

// Used only with freshly generated synthetic loopback server certificates.
internal static class LoopbackServerCertificate
{
    // The local Schannel provider rejects the default ECDSA server curve.
    // Use P-384 for synthetic Windows leaves. Leave client TLS policy intact.
    internal static ECDsa CreateLeafKey() => OperatingSystem.IsWindows()
        ? ECDsa.Create(ECCurve.NamedCurves.nistP384) : ECDsa.Create();

    internal static X509Certificate2 Prepare(X509Certificate2 generated)
    {
        if (!OperatingSystem.IsWindows()) return generated;

        // Schannel cannot acquire an ephemeral ECDSA server key (0x8009030E).
        // Import in user scope, without PersistKeySet or a trusted-store install.
        using (generated)
        {
            var pfx = generated.Export(X509ContentType.Pkcs12);
            try { return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.UserKeySet); }
            finally { CryptographicOperations.ZeroMemory(pfx); }
        }
    }
}
