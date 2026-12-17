using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecurePassword.SyncStorage;

namespace SecurePassword.Views.Sync;

internal sealed record EpochBinding(Guid Vault,uint Epoch,string KeyId,uint Budget);
internal sealed record EpochRecipient(Guid Device,string PublicKey,string RecipientKey,string Role);
internal sealed record RotationPlan(Guid Vault,Guid Operation,long Version,EpochBinding Previous,EpochBinding Next,
    EpochRecipient[] Recipients,string Phase,Guid[] Confirmed);
internal sealed record RotationSnapshot(Guid Vault,uint Epoch,long Version,bool Rotating,EpochRecipient[] Recipients,RotationPlan? Plan);
internal sealed record RotationVault(Guid Vault);
internal sealed record RotationDevice(Guid Vault,Guid Device);
internal sealed record RotationOperation(Guid Vault,Guid Operation);
internal sealed record RotationBegin(Guid Vault,Guid Operation,long Version,Guid? Revoke,string KeyId,uint Budget);
internal sealed record RotationEnvelope(Guid Device,Guid RequestId,string Challenge,long ExpiresAt,string Packet,string Commitment);
internal sealed record RotationPublish(Guid Vault,Guid Operation,RotationEnvelope[] Packets);
internal sealed record RotationPacketRequest(Guid Vault,Guid Device,Guid Operation);
internal sealed record RotationPacket(Guid Device,string KeyId,uint Budget,string Packet,PairingEpochScope Scope);
internal sealed record RotationCurrent(Guid Operation,string Phase,EpochBinding Next);
internal sealed record RotationReceiptResult(Guid Device,uint Epoch,Guid Operation);
internal sealed record RotationPublished(Guid Vault,Guid Operation,uint Epoch);
// Public, transferred through the same independent channel as genesis. No
// private keys, bearer, packet or receipt secret can enter this record.
internal sealed record AuthorityRecovery(string PreviousAuthorityId,string AuthorityId,Guid Operation,
    EpochBinding Previous,EpochBinding Next,Guid[] Devices)
{
    internal void Validate(SyncBootstrapProfile p,Guid device,string previousKey)
    {
        p.Validate();
        if(PreviousAuthorityId!=p.AuthorityId||AuthorityId==PreviousAuthorityId||
            !Guid.TryParseExact(AuthorityId,"D",out var id)||id==Guid.Empty||id.ToString("D")!=AuthorityId||
            Operation==Guid.Empty||Previous!=new EpochBinding(p.Vault,p.Epoch,previousKey,p.KeyBudget)||
            Next.Vault!=p.Vault||Next.Epoch!=p.Epoch+1||Next.Budget!=p.KeyBudget||Next.KeyId==previousKey||
            Next.KeyId.Length!=64||Next.KeyId.Any(c=>c is not(>='0' and <='9' or >='a' and <='f'))||
            Devices.Length is 0 or >256||Devices.Contains(Guid.Empty)||Devices.Distinct().Count()!=Devices.Length||
            !Devices.Contains(device)||!Devices.Contains(p.OwnerDevice))throw new InvalidDataException("Recovery scope mismatch.");
    }
}
internal sealed record ProtectedRotation(SyncBootstrapProfile Profile,Guid Device,Guid Operation,EpochBinding Next,string Key,
    Guid? Revoke=null,long Version=0,RotationEnvelope[]? Packets=null,ReceiptProof? Receipt=null,bool OwnerOperation=false)
{
    public EpochBinding? Previous {get;init;}
    public string? RecipientDigest {get;init;}
    public string? ReviewedDigest {get;init;}
    public int ReviewFormat {get;init;}
    public AuthorityRecovery? Recovery {get;init;}
    public override string ToString()=>"[protected rotation state]";
}
[JsonSourceGenerationOptions(PropertyNamingPolicy=JsonKnownNamingPolicy.CamelCase,
    UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow)]
[JsonSerializable(typeof(RotationSnapshot))]
[JsonSerializable(typeof(RotationPlan))]
[JsonSerializable(typeof(RotationVault))]
[JsonSerializable(typeof(RotationDevice))]
[JsonSerializable(typeof(RotationOperation))]
[JsonSerializable(typeof(RotationBegin))]
[JsonSerializable(typeof(RotationPublish))]
[JsonSerializable(typeof(RotationPacketRequest))]
[JsonSerializable(typeof(RotationPacket))]
[JsonSerializable(typeof(RotationCurrent))]
[JsonSerializable(typeof(RotationReceiptResult))]
[JsonSerializable(typeof(RotationPublished))]
[JsonSerializable(typeof(ProtectedRotation))]
[JsonSerializable(typeof(AuthorityRecovery))]
[JsonSerializable(typeof(EpochRecipient[]))]
internal sealed partial class RotationJson:JsonSerializerContext { }

// Manual owner/device operations only; no scheduler or dirty-tracking behavior.
// All journal delegates must address OS-protected storage in the same vault.
internal sealed class DeviceRotationWorkflow(HttpClient http,string version,IAuthenticatedHpke hpke,
    Func<Task<string?>> readIdentity,Func<Task<string?>> read,Func<string,Task> save,
    Func<SyncBootstrapProfile,CancellationToken,Task<string?>> credential,Func<long?> generation)
{
    private static readonly SemaphoreSlim gate=new(1,1);
    private static long Now=>DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    private void Check(long lease,CancellationToken ct)
    {ct.ThrowIfCancellationRequested();if(generation()!=lease)throw new InvalidOperationException("Vault session changed.");}
    private async Task Save(ProtectedRotation state,long lease,CancellationToken ct)
    {Check(lease,ct);await save(JsonSerializer.Serialize(state,RotationJson.Default.ProtectedRotation)).ConfigureAwait(false);Check(lease,ct);}
    private async Task<ProtectedRotation?> Load(long lease,CancellationToken ct)
    {var json=await read().ConfigureAwait(false);Check(lease,ct);return json is null?null:JsonSerializer.Deserialize(json,RotationJson.Default.ProtectedRotation);}
    private static void Validate(ProtectedRotation state,SyncBootstrapProfile p,Guid device)
    {
        if (state.OwnerOperation && (state.ReviewFormat != 1 || state.RecipientDigest is not { Length: 64 } ||
            state.ReviewedDigest != OperationDigest(p.Vault,p.Epoch,state.Version,state.Revoke,state.Recovery?.AuthorityId,state.RecipientDigest)))
            throw new InvalidDataException("A verified recipient review is required.");
        if(state.Profile!=p||state.Device!=device||state.Operation==Guid.Empty||state.Next.Vault!=p.Vault||state.Next.Epoch!=p.Epoch+1||
            state.Next.Budget==0)throw new InvalidDataException("Protected rotation scope mismatch.");
        if(state.Recovery is {} recovery)
        {
            recovery.Validate(p,device,state.Previous?.KeyId??throw new InvalidDataException());
            if(recovery.Next!=state.Next||recovery.Operation!=state.Operation)throw new InvalidDataException();
            if(!state.OwnerOperation&&state.Receipt is null&&state.Key==string.Empty)return;
        }
        var key=DeviceEnrollmentWorkflow.Decode(state.Key,32);
        try {if(Convert.ToHexStringLower(SHA256.HashData(key))!=state.Next.KeyId)throw new InvalidDataException("Protected rotation key mismatch.");}
        finally {CryptographicOperations.ZeroMemory(key);}
    }
    private async Task<LocalPairingRequest> Identity(SyncBootstrapProfile p,long lease,CancellationToken ct)
    {
        var json=await readIdentity().ConfigureAwait(false)??throw new InvalidDataException();Check(lease,ct);
        var local=JsonSerializer.Deserialize(json,PairingJson.Default.LocalPairingRequest)??throw new InvalidDataException();
        if(local.Origin!=p.Origin||local.Vault!=p.Vault||local.Challenge?.Version!=2||local.RecipientPrivateKey is null)throw new InvalidDataException();
        return local;
    }
    private async Task<T?> Send<T>(SyncBootstrapProfile p,string route,object body,long lease,CancellationToken ct,bool authenticate=true) where T:class
    {
        Check(lease,ct);using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);timeout.CancelAfter(TimeSpan.FromSeconds(12));
        using var request=new HttpRequestMessage(HttpMethod.Post,new Uri(new Uri(p.Origin),"/sync/v1/rotation/"+route));
        request.Content=JsonContent.Create(body,RotationJson.Default.GetTypeInfo(body.GetType())??EnrollmentJson.Default.GetTypeInfo(body.GetType())??throw new InvalidOperationException());
        request.Headers.Add("X-SecurePassword-Client-Version",version);
        if(authenticate)request.Headers.Authorization=new AuthenticationHeaderValue("Bearer",await credential(p,timeout.Token).ConfigureAwait(false)??throw new InvalidDataException());
        Check(lease,ct);
        using var response=await http.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,timeout.Token).ConfigureAwait(false);Check(lease,ct);
        if(response.StatusCode!=HttpStatusCode.OK)throw await PairingHttpException.FromAsync(response,timeout.Token).ConfigureAwait(false);
        using var json=await SyncServerProbe.ReadBoundedJsonAsync(response,timeout.Token,131072).ConfigureAwait(false);Check(lease,ct);
        if(json is null)throw new InvalidDataException("Invalid bounded rotation response.");
        return json.RootElement.ValueKind==JsonValueKind.Null?null:json.RootElement.Deserialize(typeof(T),RotationJson.Default) as T??throw new InvalidDataException();
    }
    internal async Task<RotationSnapshot> InspectAsync(SyncBootstrapProfile p,CancellationToken ct)
    {
        p.Validate();var lease=generation()??throw new InvalidOperationException("Vault is locked.");
        var result=await Send<RotationSnapshot>(p,"inspect",new RotationVault(p.Vault),lease,ct).ConfigureAwait(false)??throw new InvalidDataException();
        if(result.Vault!=p.Vault||result.Epoch!=p.Epoch||result.Recipients.Length is 0 or >256||
            result.Recipients.Select(r=>r.Device).Distinct().Count()!=result.Recipients.Length||!result.Recipients.Any(r=>r.Device==p.OwnerDevice&&r.Role=="owner"))
            throw new InvalidDataException("Recipient snapshot mismatch.");
        foreach(var r in result.Recipients){DeviceEnrollmentWorkflow.Decode(r.PublicKey,91);DeviceEnrollmentWorkflow.Decode(r.RecipientKey,32);}
        return result;
    }
    internal static string Fingerprint(string key,int length) =>
        Convert.ToHexStringLower(SHA256.HashData(DeviceEnrollmentWorkflow.Decode(key,length)));
    private static string Digest(string text) => Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(text)));
    internal static string RecipientDigest(EpochRecipient[] recipients)
    {
        if(recipients.Length is 0 or >256 || recipients.Select(x=>x.Device).Distinct().Count()!=recipients.Length ||
            recipients.Count(x=>x.Role=="owner")!=1 ||
            recipients.Any(x=>x.Device==Guid.Empty || x.Role is not ("owner" or "editor" or "viewer")))
            throw new InvalidDataException("Invalid recipient roster.");
        return Digest(string.Join('\n',recipients.OrderBy(x=>x.Device.ToString("D"),StringComparer.Ordinal)
            .Select(x=>$"{x.Device:D}|{x.Role}|{Fingerprint(x.PublicKey,91)}|{Fingerprint(x.RecipientKey,32)}")));
    }
    internal static string OperationDigest(Guid vault,uint epoch,long version,Guid? revoke,string? replacement,string roster)
    {
        if(vault==Guid.Empty||epoch==0||version<=0||revoke==Guid.Empty||revoke is not null && replacement is not null ||
            replacement is not null && (!Guid.TryParseExact(replacement,"D",out var id)||id==Guid.Empty||id.ToString("D")!=replacement))
            throw new InvalidDataException("Invalid recipient review scope.");
        var action=revoke is not null?"revoke":replacement is not null?"recovery":"rotate";
        return Digest(string.Join('\n',"SP056 recipient review v1",vault.ToString("D"),epoch.ToString(CultureInfo.InvariantCulture),
            version.ToString(CultureInfo.InvariantCulture),action,revoke?.ToString("D")??"-",replacement??"-",roster));
    }
    internal async Task BeginOwnerAsync(SyncBootstrapProfile p,Guid device,long reviewedVersion,Guid? revoke,ActiveSyncEpoch old,CancellationToken ct,
        string? recoveryAuthority=null,string? reviewedDigest=null)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var lease=generation()??throw new InvalidOperationException();old.RequireCurrent();
            if(p.Role!="owner"||device!=p.OwnerDevice||revoke==device||old.Epoch!=p.Epoch)throw new InvalidDataException();
            var state=await Load(lease,ct).ConfigureAwait(false);
            if(state is not null) {Validate(state,p,device);if(state.ReviewedDigest!=reviewedDigest||state.Revoke!=revoke||state.Version!=reviewedVersion||state.Recovery?.AuthorityId!=recoveryAuthority)throw new InvalidDataException("Pending owner rotation exists.");old.Dispose();return;}
            var snapshot=await InspectAsync(p,ct).ConfigureAwait(false);
            if(snapshot.Version!=reviewedVersion||snapshot.Rotating||(revoke is not null&&!snapshot.Recipients.Any(r=>r.Device==revoke)))throw new InvalidDataException("Reviewed recipients changed.");
            Check(lease,ct);old.RequireCurrent();
            var remaining=snapshot.Recipients.Where(r=>r.Device!=revoke).ToArray();
            var roster=RecipientDigest(remaining);
            if(reviewedDigest!=OperationDigest(p.Vault,p.Epoch,reviewedVersion,revoke,recoveryAuthority,roster))
                throw new InvalidDataException("Reviewed recipients changed.");
            var key=RandomNumberGenerator.GetBytes(32);
            try
            {
                var commitment=Convert.ToHexStringLower(SHA256.HashData(key));
                if(commitment==old.KeyCommitment)throw new CryptographicException("Fresh epoch key required.");
                var previous=new EpochBinding(p.Vault,p.Epoch,old.KeyCommitment,p.KeyBudget);
                state=new(p,device,Guid.NewGuid(),new(p.Vault,checked(p.Epoch+1),commitment,p.KeyBudget),Base64Url.EncodeToString(key),revoke,reviewedVersion,[],OwnerOperation:true)
                    {Previous=previous,RecipientDigest=roster,ReviewedDigest=reviewedDigest,ReviewFormat=1};
                if(recoveryAuthority is not null)
                {
                    var recovery=new AuthorityRecovery(p.AuthorityId,recoveryAuthority,state.Operation,previous,state.Next,remaining.Select(r=>r.Device).ToArray());
                    recovery.Validate(p,device,old.KeyCommitment);
                    state=state with {Recovery=recovery};
                }
                await Save(state,lease,ct).ConfigureAwait(false);
            }
            finally {CryptographicOperations.ZeroMemory(key);}
            old.Dispose(); // The first request may commit even when its reply is lost.
        }
        finally {gate.Release();}
    }
    internal async Task StageReceiverRecoveryAsync(SyncBootstrapProfile p,Guid device,AuthorityRecovery recovery,ActiveSyncEpoch old,CancellationToken ct)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var lease=generation()??throw new InvalidOperationException();
            if(device==p.OwnerDevice||p.Role=="owner"||old.Epoch!=p.Epoch||await Load(lease,ct).ConfigureAwait(false) is not null)
                throw new InvalidDataException("A recovery operation cannot replace an existing journal.");
            old.RequireCurrent();recovery.Validate(p,device,old.KeyCommitment);
            await Save(new ProtectedRotation(p,device,recovery.Operation,recovery.Next,string.Empty)
                {Previous=recovery.Previous,Recovery=recovery},lease,ct).ConfigureAwait(false);
            old.Dispose();
        }
        finally {gate.Release();}
    }
    internal async Task<bool> ResumeOwnerAsync(SyncBootstrapProfile p,Guid device,DeviceEnrollmentWorkflow enrollment,CancellationToken ct)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var lease=generation()??throw new InvalidOperationException();var state=await Load(lease,ct).ConfigureAwait(false);
            if(state?.OwnerOperation!=true)return false;
            VerifyJournalProfile(state,p,device);
            if(state.Next.Epoch==p.Epoch){await enrollment.RefreshAsync(p,ct).ConfigureAwait(false);Check(lease,ct);await save("null").ConfigureAwait(false);Check(lease,ct);return true;}
            Validate(state,p,device);
            RotationPlan plan;
            try {plan=await Send<RotationPlan>(p,"begin",new RotationBegin(p.Vault,state.Operation,state.Version,state.Revoke,state.Next.KeyId,state.Next.Budget),lease,ct).ConfigureAwait(false)??throw new InvalidDataException();}
            catch(PairingHttpException e) when(e.Status==HttpStatusCode.Forbidden&&state.Receipt is not null)
            {await Adopt(state,enrollment,ct).ConfigureAwait(false);Check(lease,ct);await save("null").ConfigureAwait(false);Check(lease,ct);return true;}
            if(plan.Operation!=state.Operation||plan.Vault!=p.Vault||plan.Next!=state.Next||plan.Previous!=state.Previous||
                plan.Version!=state.Version+1||RecipientDigest(plan.Recipients)!=state.RecipientDigest||
                plan.Recipients.Any(r=>r.Device==state.Revoke)||!plan.Recipients.Any(r=>r.Device==device&&r.Role=="owner") ||
                state.ReviewedDigest!=OperationDigest(p.Vault,p.Epoch,state.Version,state.Revoke,state.Recovery?.AuthorityId,RecipientDigest(plan.Recipients)))
                throw new InvalidDataException("Unconfirmed rotation plan.");
            if(plan.Phase!="active")
            {
                var local=await Identity(p,lease,ct).ConfigureAwait(false);
                var sender=Convert.FromBase64String(local.RecipientPrivateKey!);var key=DeviceEnrollmentWorkflow.Decode(state.Key,32);
                try
                {
                    if(Base64Url.EncodeToString(hpke.PublicKey(sender))!=p.OwnerRecipientKey)throw new InvalidDataException("Owner sender trust changed.");
                    var packets=new List<RotationEnvelope>();
                    foreach(var r in plan.Recipients)
                    {
                        var old=state.Packets?.SingleOrDefault(x=>x.Device==r.Device);
                        if(old is not null&&(old.ExpiresAt>Now||plan.Confirmed.Contains(r.Device))){packets.Add(old);continue;}
                        var secret=RandomNumberGenerator.GetBytes(32);
                        try
                        {
                            var scope=new PairingEpochScope(p.Origin,p.Vault,Guid.NewGuid(),Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32)),Now+300_000,
                                p.OwnerDevice,state.Next.Epoch,DevicePairingClient.Fingerprint(r.PublicKey,r.RecipientKey));
                            var box=new PairingEpochBox(hpke).SealWithReceipt(scope,sender,DeviceEnrollmentWorkflow.Decode(r.RecipientKey,32),key,secret);
                            packets.Add(new(r.Device,scope.RequestId,scope.Challenge,scope.ExpiresAt,Base64Url.EncodeToString(box),Base64Url.EncodeToString(SHA256.HashData(secret))));
                        }finally {CryptographicOperations.ZeroMemory(secret);}
                    }
                    state=state with {Packets=packets.ToArray()};await Save(state,lease,ct).ConfigureAwait(false);
                }finally {CryptographicOperations.ZeroMemory(sender);CryptographicOperations.ZeroMemory(key);}
                var persisted=await Load(lease,ct).ConfigureAwait(false)??throw new InvalidDataException();
                Validate(persisted,p,device);
                if(persisted.Operation!=state.Operation||persisted.ReviewedDigest!=state.ReviewedDigest||
                    persisted.Next!=state.Next||persisted.Packets is null||!persisted.Packets.SequenceEqual(state.Packets!))
                    throw new InvalidDataException("Protected review changed before publication.");
                var published=await Send<RotationPublished>(p,"publish",new RotationPublish(p.Vault,state.Operation,state.Packets!),lease,ct).ConfigureAwait(false);
                if(published?.Epoch!=state.Next.Epoch||published.Operation!=state.Operation||published.Vault!=p.Vault)throw new InvalidDataException();
                state=await Receive(state,p,device,lease,ct).ConfigureAwait(false);
                try {plan=await Send<RotationPlan>(p,"activate",new RotationOperation(p.Vault,state.Operation),lease,ct).ConfigureAwait(false)??throw new InvalidDataException();}
                catch(PairingHttpException e) when(e.Status==HttpStatusCode.Conflict){return true;} // Other recipients still need to confirm.
            }
            if(plan.Phase!="active"||plan.Next!=state.Next)throw new InvalidDataException();
            await Adopt(state,enrollment,ct).ConfigureAwait(false);Check(lease,ct);await save("null").ConfigureAwait(false);Check(lease,ct);return true;
        }
        finally {gate.Release();}
    }
    internal async Task<bool> CheckDeviceAsync(SyncBootstrapProfile p,Guid device,DeviceEnrollmentWorkflow enrollment,CancellationToken ct)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var lease=generation()??throw new InvalidOperationException();
            var state=await Load(lease,ct).ConfigureAwait(false);
            if(state is not null)VerifyJournalProfile(state,p,device);
            if(state is not null&&state.Next.Epoch==p.Epoch)
            {await enrollment.RefreshAsync(p,ct).ConfigureAwait(false);Check(lease,ct);await save("null").ConfigureAwait(false);Check(lease,ct);return false;} // Protected adoption already committed.
            RotationCurrent? current;
            try {current=await Send<RotationCurrent>(p,"current",new RotationDevice(p.Vault,device),lease,ct).ConfigureAwait(false);}
            catch(PairingHttpException e) when(e.Status==HttpStatusCode.Forbidden&&state?.Receipt is not null)
            {await Adopt(state,enrollment,ct).ConfigureAwait(false);Check(lease,ct);await save("null").ConfigureAwait(false);Check(lease,ct);return false;}
            if(current is null||current.Next.Epoch==p.Epoch)
            {
                if(state is null)return false;
                enrollment.Dispose();return true;
            }
            enrollment.Dispose();
            if(current.Next.Vault!=p.Vault||current.Next.Epoch!=p.Epoch+1)throw new InvalidDataException();
            if(state is not null) {Validate(state,p,device);if(state.Operation!=current.Operation||state.Next!=current.Next)throw new InvalidDataException();}
            if(current.Phase=="published")
            {
                if(state is null)state=new(p,device,current.Operation,current.Next,string.Empty);
                state=await Receive(state,p,device,lease,ct).ConfigureAwait(false);
                enrollment.Dispose();return true;
            }
            if(current.Phase=="active")
            {if(state?.Receipt is null)throw new InvalidDataException("Verified rotation receipt unavailable.");await Adopt(state,enrollment,ct).ConfigureAwait(false);Check(lease,ct);await save("null").ConfigureAwait(false);Check(lease,ct);return false;}
            enrollment.Dispose();return true;
        }
        finally {gate.Release();}
    }
    private async Task<ProtectedRotation> Receive(ProtectedRotation state,SyncBootstrapProfile p,Guid device,long lease,CancellationToken ct,
        Guid? replacedRequest=null)
    {
        if(state.Receipt is null)
        {
            var packet=await Send<RotationPacket>(p,"packet",new RotationPacketRequest(p.Vault,device,state.Operation),lease,ct).ConfigureAwait(false)??throw new InvalidDataException();
            var local=await Identity(p,lease,ct).ConfigureAwait(false);using var signing=DeviceEnrollmentWorkflow.SigningKey(local);
            if(packet.Scope.RequestId==replacedRequest||packet.Device!=device||packet.KeyId!=state.Next.KeyId||packet.Budget!=state.Next.Budget||packet.Scope.Origin!=p.Origin||
                packet.Scope.Vault!=p.Vault||packet.Scope.OwnerDevice!=p.OwnerDevice||packet.Scope.Epoch!=state.Next.Epoch||
                packet.Scope.Fingerprint!=DevicePairingClient.Fingerprint(local.Challenge!.PublicKey,local.RecipientKey))throw new InvalidDataException();
            var recipient=Convert.FromBase64String(local.RecipientPrivateKey!);byte[]? clear=null;
            try
            {
                if(Base64Url.EncodeToString(hpke.PublicKey(recipient))!=local.RecipientKey)throw new InvalidDataException();
                clear=new PairingEpochBox(hpke).OpenWithReceipt(packet.Scope,DeviceEnrollmentWorkflow.Decode(p.OwnerRecipientKey,32),recipient,DeviceEnrollmentWorkflow.Decode(packet.Packet,112));
                if(clear.Length!=64||Convert.ToHexStringLower(SHA256.HashData(clear.AsSpan(0,32)))!=state.Next.KeyId)throw new CryptographicException("Rotation actual key mismatch.");
                var secret=Base64Url.EncodeToString(clear.AsSpan(32));var token=Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
                var hash=Base64Url.EncodeToString(SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(token)));
                var signature=DeviceEnrollmentWorkflow.Sign(signing,"SecurePassword pairing receipt","2",p.Origin,p.Vault.ToString("D"),
                    packet.Scope.RequestId.ToString("D"),state.Next.Epoch.ToString(CultureInfo.InvariantCulture),secret,hash);
                state=state with {Key=Base64Url.EncodeToString(clear.AsSpan(0,32)),Receipt=new(p.Origin,p.Vault,packet.Scope.RequestId,state.Next.Epoch,secret,token,signature)};
                await Save(state,lease,ct).ConfigureAwait(false);
            }finally {CryptographicOperations.ZeroMemory(recipient);if(clear is not null)CryptographicOperations.ZeroMemory(clear);}
        }
        RotationReceiptResult? accepted;
        try { accepted=await Send<RotationReceiptResult>(p,"receipt",state.Receipt,lease,ct,false).ConfigureAwait(false); }
        catch(PairingHttpException e) when(e.Status==HttpStatusCode.Forbidden&&replacedRequest is null)
        {
            // An unconfirmed packet may have expired while offline. Only a
            // different authenticated packet for the same operation and key
            // can replace the pending receipt. Never loop on a denial.
            return await Receive(state with {Receipt=null},p,device,lease,ct,state.Receipt.RequestId).ConfigureAwait(false);
        }
        if(accepted?.Device!=device||accepted.Epoch!=state.Next.Epoch||accepted.Operation!=state.Operation)throw new InvalidDataException();
        return state;
    }
    private static void VerifyJournalProfile(ProtectedRotation state,SyncBootstrapProfile p,Guid device)
    {
        var expected=state.Next.Epoch==p.Epoch?state.Profile with {Epoch=state.Next.Epoch,KeyBudget=state.Next.Budget,
            AuthorityId=state.Recovery?.AuthorityId??state.Profile.AuthorityId}:state.Profile;
        if(state.Device!=device||expected!=p)throw new InvalidDataException("Rotation trust root changed.");
    }
    private static async Task Adopt(ProtectedRotation state,DeviceEnrollmentWorkflow enrollment,CancellationToken ct)
    {
        var key=DeviceEnrollmentWorkflow.Decode(state.Key,32);
        try {await enrollment.AdoptRotationAsync(state.Profile,state.Profile with {Epoch=state.Next.Epoch,KeyBudget=state.Next.Budget},key,state.Next.KeyId,ct,state.Recovery).ConfigureAwait(false);}
        finally {CryptographicOperations.ZeroMemory(key);}
    }
}
