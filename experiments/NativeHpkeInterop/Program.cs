using System.Runtime.InteropServices;
using SecurePassword.NativeHpkeInterop;

if (args is not [var native, var vector, var output, var input] || !Path.IsPathFullyQualified(native))
    throw new ArgumentException("Pass an absolute native library path, a public vector file, an output path and a peer packet path or '-'.");

var library = NativeLibrary.Load(native);
try
{
    byte[]? peer = input == "-" ? null : File.ReadAllBytes(input);
    File.WriteAllBytes(output, InteropCheck.Run(library, File.ReadAllText(vector), peer));
    Console.WriteLine(peer is null ? "PASS RFC vector, round trip and rejection checks" :
        "PASS RFC vector, round trip, rejection checks and peer packet");
}
finally { NativeLibrary.Free(library); }
