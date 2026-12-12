using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecurePassword.SyncStorage;

namespace SecurePassword.Views.Sync;

internal sealed record OwnerBootstrapRequest(string Origin,Guid Vault,Guid Subject,string Kind,string NonceOrigin,string AuthorityId,uint KeyBudget);
internal sealed record OwnerGenesis(Guid Vault,Guid Device,Guid Subject,string PublicKey,string RecipientKey,uint Epoch,string Visibility,string Kind,string KeyId,uint Budget);
internal sealed record OwnerBootstrapBundle(SyncBootstrapProfile Profile,LocalPairingRequest Identity,ProtectedEnrollmentState State,OwnerGenesis Genesis)
{
    public bool PrimaryState {get;init;}
    public override string ToString()=>"[protected owner bootstrap]";
}
[JsonSourceGenerationOptions(PropertyNamingPolicy=JsonKnownNamingPolicy.CamelCase,UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow)]
[JsonSerializable(typeof(OwnerBootstrapRequest))]
[JsonSerializable(typeof(OwnerBootstrapBundle))]
[JsonSerializable(typeof(OwnerGenesis))]
internal sealed partial class BootstrapJson:JsonSerializerContext { }

// First owner genesis is deliberately outside HTTP. A single atomic protected
// value retains all private material. Only Genesis and Profile may be exported.
internal static class OwnerBootstrap
{
    private static readonly SemaphoreSlim gate=new(1,1);
    internal static async Task<OwnerBootstrapBundle> CreateAsync(OwnerBootstrapRequest request,IAuthenticatedHpke hpke,
        Func<Task<bool>> occupied,Func<string,Task> save,Func<long?> generation,CancellationToken ct)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var lease=generation()??throw new InvalidOperationException("Vault is locked.");
            void Check(){ct.ThrowIfCancellationRequested();if(generation()!=lease)throw new InvalidOperationException("Vault session changed.");}
            if(request.Subject==Guid.Empty||request.Kind is not("personal" or "shared"))throw new InvalidDataException();
            if(await occupied().ConfigureAwait(false))throw new InvalidDataException("Existing sync identity cannot be replaced.");Check();
            using var signing=ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var signPrivate=signing.ExportPkcs8PrivateKey();var recipient=hpke.GeneratePrivateKey();var key=RandomNumberGenerator.GetBytes(32);
            try
            {
                var device=Guid.NewGuid();var id=Guid.NewGuid();var recipientPublic=Base64Url.EncodeToString(hpke.PublicKey(recipient));
                var profile=new SyncBootstrapProfile(request.Origin,request.Vault,device,recipientPublic,1,"owner",request.NonceOrigin,request.AuthorityId,request.KeyBudget);
                profile.Validate();
                var challenge=new PairingChallenge(2,request.Origin,request.Vault,id,DevicePairingClient.PublicKey(signing),
                    Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32)),DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()+300_000,recipientPublic);
                var identity=new LocalPairingRequest(request.Origin,request.Vault,id,Convert.ToBase64String(signPrivate),challenge,recipientPublic,Convert.ToBase64String(recipient));
                string Token()=>Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
                var state=new ProtectedEnrollmentState(id,device,1,string.Empty,Token(),Guid.NewGuid(),null,Token(),Guid.NewGuid())
                {TrustedGenesis=true,EpochKey=Base64Url.EncodeToString(key),ReceiptConfirmed=true,TrustBinding=DeviceEnrollmentWorkflow.TrustBinding(profile)};
                var genesis=new OwnerGenesis(request.Vault,device,request.Subject,challenge.PublicKey,recipientPublic,1,"uniform-vault",request.Kind,
                    Convert.ToHexStringLower(SHA256.HashData(key)),request.KeyBudget);
                var bundle=new OwnerBootstrapBundle(profile,identity,state,genesis){PrimaryState=true};
                Check();await save(JsonSerializer.Serialize(bundle,BootstrapJson.Default.OwnerBootstrapBundle)).ConfigureAwait(false);Check();return bundle;
            }
            finally {CryptographicOperations.ZeroMemory(signPrivate);CryptographicOperations.ZeroMemory(recipient);CryptographicOperations.ZeroMemory(key);}
        }
        finally {gate.Release();}
    }
}
