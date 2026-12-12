using System.Runtime.InteropServices;
using SecurePassword.NativeHpkeInterop;
using SecurePassword.SyncStorage;
using System.Security.Cryptography;

if(args is ["--packaged",var nativeDirectory,var packagedVector,var packagedPacket,..] && args.Length<=5)
{
    if(!PackagedHpkeProvider.TryOpen(nativeDirectory,out var provider))throw new CryptographicException("Packaged provider unavailable.");
    using(provider){File.WriteAllBytes(packagedPacket,InteropCheck.Run(provider!,File.ReadAllText(packagedVector),
        args.Length==5?File.ReadAllBytes(args[4]):null));await WorkflowInteropCheck.Run(provider!);}
    Console.WriteLine("PASS production catalog provider from MAUI package directory");return;
}
if (args is ["--rotation", var rotationNative, var rotationScript])
{
    using var provider=PackagedHpkeProvider.OpenVerifiedArtifact(rotationNative,
        new("diagnostic",Path.GetFileName(rotationNative),Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(rotationNative))),"3.5.10"));
    await RotationInteropCheck.Run(provider,rotationScript);return;
}
if (args is ["--enrollment", var enrollmentNative, var serverScript])
{
    using var provider = PackagedHpkeProvider.OpenVerifiedArtifact(enrollmentNative,
        new("diagnostic", Path.GetFileName(enrollmentNative), Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(enrollmentNative))), "3.5.10"));
    await EnrollmentInteropCheck.Run(provider, serverScript);
    return;
}
if (args.Length is not (4 or 5) || !Path.IsPathFullyQualified(args[0]))
    throw new ArgumentException("Pass an absolute native library path, a public vector file, an output path and a peer packet path or '-'.");

var native = args[0]; var vector = args[1]; var output = args[2]; var input = args[3];
using var hpke = PackagedHpkeProvider.OpenVerifiedArtifact(native,
    new("diagnostic", Path.GetFileName(native), Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(native))), args.Length == 5 ? args[4] : "3.5.9"));
    byte[]? peer = input == "-" ? null : File.ReadAllBytes(input);
    File.WriteAllBytes(output, InteropCheck.Run(hpke, File.ReadAllText(vector), peer));
    Console.WriteLine(peer is null ? "PASS RFC vector, round trip and rejection checks" :
        "PASS RFC vector, round trip, rejection checks and peer packet");
await WorkflowInteropCheck.Run(hpke);
