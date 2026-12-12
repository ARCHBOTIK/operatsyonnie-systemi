using System.Security.Cryptography;
using SecurePassword.SyncStorage;
using Xunit;

namespace SecurePassword.Tests;

public sealed class HpkeArtifactTests
{
    [Fact]
    public void MissingApprovedArtifactCannotLoadAWorkingDirectoryDll()
    {
        var directory = Directory.CreateTempSubdirectory("sp-hpke-unapproved-");
        try
        {
            File.WriteAllText(Path.Combine(directory.FullName, "libcrypto-3-x64.dll"), "synthetic invalid DLL");
            Assert.False(PackagedHpkeProvider.TryOpen(directory.FullName, out var provider));
            Assert.Null(provider);
        }
        finally { directory.Delete(recursive: true); }
    }

    [Fact]
    public void HashMismatchIsRejectedBeforeNativeCodeIsLoaded()
    {
        var directory = Directory.CreateTempSubdirectory("sp-hpke-integrity-");
        try
        {
            var file = Path.Combine(directory.FullName, "unapproved.dll");
            File.WriteAllText(file, "synthetic non-executable bytes");
            Assert.Throws<CryptographicException>(() => PackagedHpkeProvider.OpenVerifiedArtifact(file,
                new("win-x64", "unapproved.dll", new string('0', 64), "3.5.10")));
        }
        finally { directory.Delete(recursive: true); }
    }
}
