using System.Text.Json;

namespace SecurePassword.Views.Sync;

internal static class SyncProtectedStorage
{
    internal const string Profile="securepassword.trusted-sync-bootstrap.v1";
    internal const string Identity="securepassword.pending-device-pairing";
    internal const string Enrollment="securepassword.device-enrollment.v1";
    internal const string Owner="securepassword.owner-bootstrap.v1";
    internal const string Rotation="securepassword.device-rotation.v1";
    internal static async Task WriteAsync(string key, string value)
    {
        await SecureStorage.Default.SetAsync(key, value).ConfigureAwait(false);
#if ANDROID
        // MAUI 10.0.41 uses SharedPreferences.Editor.Apply(). Wait for pending
        // disk writes before exposing genesis, issuing a proof or advancing a
        // rotation. The empty editor never handles plaintext or changes keys.
        await Task.Run(() =>
        {
            var context = Android.App.Application.Context;
            var name = context.PackageName + ".microsoft.maui.essentials.preferences";
            using var editor = context.GetSharedPreferences(name, Android.Content.FileCreationMode.Private)?.Edit();
            if (editor?.Commit() != true) throw new IOException("Protected sync storage unavailable.");
        }).ConfigureAwait(false);
        if (await SecureStorage.Default.GetAsync(key).ConfigureAwait(false) != value)
            throw new InvalidDataException("Protected sync state could not be verified.");
#endif
    }

    private static async Task<OwnerBootstrapBundle?> Bundle()
    {
        var json=await SecureStorage.Default.GetAsync(Owner);
        var bundle=json is null?null:JsonSerializer.Deserialize(json,BootstrapJson.Default.OwnerBootstrapBundle)??throw new InvalidDataException();
        if(bundle is not null&&!bundle.PrimaryState)throw new InvalidDataException("Owner protected state requires explicit recovery.");
        return bundle;
    }
    internal static async Task<string?> ReadIdentityAsync()=>await SecureStorage.Default.GetAsync(Identity)??
        ((await Bundle()) is {} bundle?JsonSerializer.Serialize(bundle.Identity,PairingJson.Default.LocalPairingRequest):null);
    internal static async Task<string?> ReadEnrollmentAsync()
    {
        var bundle=await Bundle();
        return bundle is not null?JsonSerializer.Serialize(bundle.State,EnrollmentJson.Default.ProtectedEnrollmentState):await SecureStorage.Default.GetAsync(Enrollment);
    }
    internal static async Task SaveEnrollmentAsync(string value)
    {
        var bundle=await Bundle();
        if(bundle is null){await WriteAsync(Enrollment,value);return;}
        var state=JsonSerializer.Deserialize(value,EnrollmentJson.Default.ProtectedEnrollmentState)??throw new InvalidDataException();
        if(state.Device!=bundle.Genesis.Device||state.RequestId!=bundle.Identity.Id||!state.TrustedGenesis)throw new InvalidDataException("Owner identity changed.");
        DeviceEnrollmentWorkflow.ResolveProfile(bundle.Profile,value);
        await WriteAsync(Owner,JsonSerializer.Serialize(bundle with{State=state},BootstrapJson.Default.OwnerBootstrapBundle));
    }
    internal static async Task<SyncBootstrapProfile?> ReadProfileAsync()
    {
        var json=await SecureStorage.Default.GetAsync(Profile);
        var root=json is null?(await Bundle())?.Profile:JsonSerializer.Deserialize(json,EnrollmentJson.Default.SyncBootstrapProfile)??throw new InvalidDataException();
        return root is null?null:DeviceEnrollmentWorkflow.ResolveProfile(root,await ReadEnrollmentAsync());
    }
}
