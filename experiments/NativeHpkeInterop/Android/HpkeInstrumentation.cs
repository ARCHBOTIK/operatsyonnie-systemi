using System.Runtime.InteropServices;
using Android.App;
using Android.OS;
using Android.Runtime;
using SecurePassword.NativeHpkeInterop;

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
            var library = NativeLibrary.Load("libsecurepassword_hpke_probe.so", GetType().Assembly, null);
            try
            {
                var vector = File.ReadAllText(Path.Combine(files, "interop-vector.json"));
                var windows = File.ReadAllBytes(Path.Combine(files, "interop-windows.bin"));
                File.WriteAllBytes(Path.Combine(files, "interop-android.bin"), InteropCheck.Run(library, vector, windows));
            }
            finally { NativeLibrary.Free(library); }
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
