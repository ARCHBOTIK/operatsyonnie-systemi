using System.Runtime.InteropServices;
using Android.App;
using Android.OS;
using Android.Runtime;
using SecurePassword.NativeHpkeInterop;
using SecurePassword.SyncStorage;

[Instrumentation(Name = Package + ".Runner", TargetPackage = Package)]
public sealed class HpkeInstrumentation : Instrumentation
{
    private const string Package = "com.hillariot.vaultpass.hpkeinterop1205";

    public HpkeInstrumentation(IntPtr handle, JniHandleOwnership ownership) : base(handle, ownership) { }

    public override void OnCreate(Bundle? arguments)
    {
        base.OnCreate(arguments);
        Start();
    }

    public override void OnStart()
    {
        using var result = new Bundle();
        try
        {
            if (TargetContext?.PackageName != Package ||
                (OperatingSystem.IsAndroidVersionAtLeast(28) && Android.App.Application.ProcessName != Package))
                throw new InvalidDataException("Expected the fixture process.");
            var files = TargetContext.FilesDir!.AbsolutePath;
            var native=TargetContext.ApplicationInfo!.NativeLibraryDir!;
            using var provider=PackagedHpkeProvider.OpenVerifiedArtifact(Path.Combine(native,"libsecurepassword_hpke.so"),
                new("diagnostic","libsecurepassword_hpke.so",File.ReadAllText(Path.Combine(files,"interop-sha256.txt")).Trim(),"3.5.10"));
                var vector = File.ReadAllText(Path.Combine(files, "interop-vector.json"));
                var windows = File.ReadAllBytes(Path.Combine(files, "interop-windows.bin"));
                File.WriteAllBytes(Path.Combine(files, "interop-android.bin"), InteropCheck.Run(provider, vector, windows));
            result.PutString("stream", $"\nPASS Android HPKE vector, Windows packet, native round trip and negative checks ({RuntimeInformation.ProcessArchitecture})\n");
            Finish(Result.Ok, result);
        }
        catch (Exception error)
        {
            result.PutString("stream", $"\nFAIL Android HPKE {error.GetType().Name}\n");
            Finish(Result.Canceled, result);
        }
    }
}
