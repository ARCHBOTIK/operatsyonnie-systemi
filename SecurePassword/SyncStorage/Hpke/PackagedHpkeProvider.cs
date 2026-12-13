using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace SecurePassword.SyncStorage;

internal sealed record HpkeNativeArtifact(string Runtime, string FileName, string Sha256, string Version);

// Exact source-verified runtime bytes. Device acceptance is tracked separately
// in the native inventory and SP-056 technical report.
internal static class ApprovedHpkeArtifacts
{
    internal static readonly HpkeNativeArtifact[] All = [
        new("win-x64", "libcrypto-3-x64.dll",
            "b133d3380942aadaa80ef3453c7eb883a63fb5d246660e10dbf13fbfc264fc85", "3.5.10"),
        new("android-arm64", "libsecurepassword_hpke.so",
            "ef23117ed6f038202b63afec6e663eaeeb466a1108aada8c1bd55df295bb5925", "3.5.10"),
        new("android-x64", "libsecurepassword_hpke.so",
            "c6847ebb6bab7b820145bfb953e73e8d354e9c589eb218707a019f910eb4ed2f", "3.5.10")
    ];
}

public sealed unsafe class PackagedHpkeProvider : IAuthenticatedHpke, IDisposable
{
    private readonly object gate = new();
    private nint library, context, provider;
    private readonly OpenSslHpke hpke;
    private readonly delegate* unmanaged[Cdecl]<nint, void> freeContext;
    private readonly delegate* unmanaged[Cdecl]<nint, int> unloadProvider;

    public static bool TryOpen(string appNativeDirectory, out PackagedHpkeProvider? result)
    {
        result = null;
        var os = OperatingSystem.IsWindows() ? "win" : OperatingSystem.IsAndroid() ? "android" : "unsupported";
        var arch = RuntimeInformation.ProcessArchitecture.ToString().ToLowerInvariant();
        var artifact = ApprovedHpkeArtifacts.All.SingleOrDefault(a => a.Runtime == os + "-" + arch && a.Version == "3.5.10");
        if (artifact is null || !Path.IsPathFullyQualified(appNativeDirectory)) return false;
        try
        {
            result = OpenVerifiedArtifact(Path.Combine(appNativeDirectory, artifact.FileName), artifact);
            return true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            CryptographicException or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        { return false; }
    }

    // Test/diagnostic access cannot populate the production artifact catalog.
    internal static PackagedHpkeProvider OpenVerifiedArtifact(string path, HpkeNativeArtifact artifact)
    {
        if (!Path.IsPathFullyQualified(path) || Path.GetFileName(path) != artifact.FileName ||
            artifact.Version is not ("3.5.9" or "3.5.10") || artifact.Sha256.Length != 64)
            throw new CryptographicException("Unapproved HPKE artifact.");
        using (var file = File.OpenRead(path))
            if (!Convert.ToHexString(SHA256.HashData(file)).Equals(artifact.Sha256, StringComparison.OrdinalIgnoreCase))
                throw new CryptographicException("HPKE artifact integrity check failed.");
        var handle = NativeLibrary.Load(path, typeof(PackagedHpkeProvider).Assembly,
            OperatingSystem.IsWindows() ? DllImportSearchPath.UseDllDirectoryForDependencies | DllImportSearchPath.System32 : null);
        try { return new(handle, artifact.Version); }
        catch { NativeLibrary.Free(handle); throw; }
    }

    private PackagedHpkeProvider(nint handle, string expectedVersion)
    {
        library = handle;
        var version = (delegate* unmanaged[Cdecl]<int, nint>)NativeLibrary.GetExport(handle, "OpenSSL_version");
        if (!(Marshal.PtrToStringUTF8(version(0))?.StartsWith("OpenSSL " + expectedVersion + " ", StringComparison.Ordinal) ?? false))
            throw new CryptographicException("Unexpected HPKE provider version.");
        var newContext = (delegate* unmanaged[Cdecl]<nint>)NativeLibrary.GetExport(handle, "OSSL_LIB_CTX_new");
        freeContext = (delegate* unmanaged[Cdecl]<nint, void>)NativeLibrary.GetExport(handle, "OSSL_LIB_CTX_free");
        var loadProvider = (delegate* unmanaged[Cdecl]<nint, byte*, nint>)NativeLibrary.GetExport(handle, "OSSL_PROVIDER_load");
        unloadProvider = (delegate* unmanaged[Cdecl]<nint, int>)NativeLibrary.GetExport(handle, "OSSL_PROVIDER_unload");
        context = newContext();
        if (context == 0) throw new CryptographicException("HPKE context unavailable.");
        try
        {
            fixed (byte* name = "default\0"u8) provider = loadProvider(context, name);
            if (provider == 0) throw new CryptographicException("HPKE default provider unavailable.");
            hpke = new(handle, context);
        }
        catch
        {
            if (provider != 0) unloadProvider(provider);
            freeContext(context);
            provider = context = 0;
            throw;
        }
    }

    private void Check() => ObjectDisposedException.ThrowIf(library == 0, this);
    public byte[] GeneratePrivateKey() { lock (gate) { Check(); return hpke.GeneratePrivateKey(); } }
    public byte[] PublicKey(ReadOnlySpan<byte> key) { lock (gate) { Check(); return hpke.PublicKey(key); } }
    public byte[] Seal(ReadOnlySpan<byte> sender, ReadOnlySpan<byte> recipient, ReadOnlySpan<byte> info,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> clear)
    { lock (gate) { Check(); return hpke.Seal(sender, recipient, info, aad, clear); } }
    public byte[] Open(ReadOnlySpan<byte> sender, ReadOnlySpan<byte> recipient, ReadOnlySpan<byte> info,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> packet)
    { lock (gate) { Check(); return hpke.Open(sender, recipient, info, aad, packet); } }
    public void Dispose()
    {
        lock (gate)
        {
            if (library == 0) return;
            unloadProvider(provider);
            freeContext(context);
            NativeLibrary.Free(library);
            library = provider = context = 0;
        }
    }
}
