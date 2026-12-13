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
    private string? phase;
    private int port;

    public HpkeInstrumentation(IntPtr handle, JniHandleOwnership ownership) : base(handle, ownership) { }

    public override void OnCreate(Bundle? arguments)
    {
        base.OnCreate(arguments);
        phase = arguments?.GetString("phase");
        int.TryParse(arguments?.GetString("port"), out port);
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
            if (phase is null)
            {
                var native = TargetContext.ApplicationInfo!.NativeLibraryDir!;
                if (!PackagedHpkeProvider.TryOpen(native, out var provider)) throw new InvalidDataException("Catalog");
                using (provider)
                {
                    var vector = File.ReadAllText(Path.Combine(files, "interop-vector.json"));
                    var windows = File.ReadAllBytes(Path.Combine(files, "interop-windows.bin"));
                    File.WriteAllBytes(Path.Combine(files, "interop-android.bin"), InteropCheck.Run(provider!, vector, windows));
                }
                result.PutString("stream", $"\nPASS Android HPKE vector, Windows packet, native round trip and negative checks ({RuntimeInformation.ProcessArchitecture})\n");
            }
            else
            {
                Task.Run(() => InstalledChecks.Run(files, phase, port)).GetAwaiter().GetResult();
                result.PutString("stream", $"\nPASS installed {phase}\n");
            }
            Finish(Result.Ok, result);
        }
        catch (Exception error)
        {
            // Report code locations only. Never log request bodies, tokens or keys.
            var detail = error.Message switch
            {
                "Credential challenge mismatch." => "challenge",
                "Credential scope mismatch." => "scope",
                _ => ""
            };
            result.PutString("stream", $"\nFAIL Android HPKE {InstalledChecks.Step} {detail} {error.GetType().Name} {error.StackTrace}\n");
            Finish(Result.Canceled, result);
        }
    }
}
