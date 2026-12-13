using System.Text.Json;
using SecurePassword.SyncStorage;
using SecurePassword.Views.Devices;

namespace SecurePassword.Views.Sync;

// One unlocked vault, same HTTP verifier, protected identity and rotation engine
// as pairing. DevicesPage supplies the reviewed server generation unchanged.
internal sealed class HttpDeviceAccessSource : IDeviceAccessSource,IKeyRotationSource,IDisposable
{
    private readonly VaultSessionService session;
    private readonly DeviceEnrollmentWorkflow enrollment;
    private readonly DeviceRotationWorkflow rotation;
    private SyncBootstrapProfile profile;
    private readonly Guid device;
    private HttpDeviceAccessSource(VaultSessionService session,SyncBootstrapProfile profile,Guid device,HttpClient http,IAuthenticatedHpke hpke)
    {
        this.session=session;this.profile=profile;this.device=device;
        var version=typeof(DevicePairingClient).Assembly.GetName().Version!.ToString(3);
        enrollment=new(http,version,hpke,SyncProtectedStorage.ReadIdentityAsync,SyncProtectedStorage.ReadEnrollmentAsync,
            SyncProtectedStorage.SaveEnrollmentAsync,()=>session.IsAuthenticated?session.Generation:null);
        rotation=new(http,version,hpke,SyncProtectedStorage.ReadIdentityAsync,()=>SecureStorage.Default.GetAsync(SyncProtectedStorage.Rotation),
            value=>SyncProtectedStorage.WriteAsync(SyncProtectedStorage.Rotation,value),(p,ct)=>enrollment.CredentialAsync(p,ct),()=>session.IsAuthenticated?session.Generation:null);
        session.StateChanged+=Changed;
    }
    internal static async Task<IDeviceAccessSource?> CreateAsync(VaultSessionService session,HttpClient http,IAuthenticatedHpke? hpke)
    {
        if(hpke is null||!session.IsAuthenticated)return null;
        var lease=session.Generation;var p=await SyncProtectedStorage.ReadProfileAsync();
        var json=await SyncProtectedStorage.ReadEnrollmentAsync();
        if(!session.IsAuthenticated||session.Generation!=lease)throw new InvalidOperationException("Vault session changed.");
        if(p?.Role!="owner"||json is null)return null;
        var state=JsonSerializer.Deserialize(json,EnrollmentJson.Default.ProtectedEnrollmentState)??throw new InvalidDataException();
        if(state.Device!=p.OwnerDevice)return null;
        return new HttpDeviceAccessSource(session,p,state.Device,http,hpke);
    }
    private void Changed(){if(!session.IsAuthenticated)enrollment.Dispose();}
    public async Task<DeviceSnapshot> ReadAsync(CancellationToken ct)
    {
        if(!session.IsAuthenticated)throw new InvalidOperationException("Vault is locked.");
        var lease=session.Generation;
        await rotation.ResumeOwnerAsync(profile,device,enrollment,ct);
        profile=await SyncProtectedStorage.ReadProfileAsync()??throw new InvalidDataException();
        var snapshot=await rotation.InspectAsync(profile,ct);
        if(!session.IsAuthenticated||session.Generation!=lease)throw new InvalidOperationException("Vault session changed.");
        return new DeviceSnapshot(snapshot.Version,snapshot.Recipients.Select(r=>new DeviceRow(r.Device.ToString("D"),
            r.Device==profile.OwnerDevice?"Владелец":r.Device.ToString("D"),Views.Devices.DevicePlatform.Other,null,DeviceState.Active)).ToArray());
    }
    public async Task<RetireStatus> RetireAsync(RetirePlan plan,CancellationToken ct)
    {
        if(!Guid.TryParseExact(plan.Handle,"D",out var target)||target==profile.OwnerDevice)return RetireStatus.Rejected;
        var latest=await ReadAsync(ct);
        if(!DeviceAccess.MaySubmit(plan,latest,true))return RetireStatus.Stale;
        await enrollment.EnrollAsync(profile,ct);
        await rotation.BeginOwnerAsync(profile,device,plan.ReviewedGeneration,target,enrollment.Active??throw new InvalidDataException(),ct);
        await rotation.ResumeOwnerAsync(profile,device,enrollment,ct);
        return RetireStatus.Accepted;
    }
    public void Dispose(){session.StateChanged-=Changed;enrollment.Dispose();}
    public async Task<RetireStatus> RotateAsync(long reviewedGeneration,CancellationToken ct)
    {
        var latest=await ReadAsync(ct);if(latest.Generation!=reviewedGeneration)return RetireStatus.Stale;
        await enrollment.EnrollAsync(profile,ct);
        await rotation.BeginOwnerAsync(profile,device,reviewedGeneration,null,enrollment.Active??throw new InvalidDataException(),ct);
        await rotation.ResumeOwnerAsync(profile,device,enrollment,ct);return RetireStatus.Accepted;
    }
}
