using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecurePassword.SyncStorage;

namespace SecurePassword.Views.Sync;

internal sealed record OwnerPairingApproval(Guid RequestId,string Fingerprint,Guid Subject,string Role);
internal sealed record OwnerEpochOffer(Guid Vault,Guid RequestId,uint Epoch,Guid Subject,string Role,string Packet,string Commitment);
internal sealed record OwnerOfferAccepted(Guid Device,uint Epoch);
internal sealed record ProtectedOwnerOffer(SyncBootstrapProfile Profile,OwnerPairingApproval Approval,long ExpiresAt,OwnerEpochOffer Offer);
[JsonSourceGenerationOptions(PropertyNamingPolicy=JsonKnownNamingPolicy.CamelCase,UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow)]
[JsonSerializable(typeof(OwnerPairingApproval))]
[JsonSerializable(typeof(OwnerEpochOffer))]
[JsonSerializable(typeof(OwnerOfferAccepted))]
[JsonSerializable(typeof(ProtectedOwnerOffer))]
internal sealed partial class OwnerOfferJson:JsonSerializerContext { }

// Review/decision and envelope publishing are production operations. The owner
// must have verified the recipient fingerprint through the existing trusted flow.
internal sealed class OwnerEnrollmentWorkflow(HttpClient http,string version,IAuthenticatedHpke hpke,
    Func<Task<string?>> readIdentity,Func<Task<string?>> read,Func<string,Task> save,Func<long?> generation)
{
    private static readonly SemaphoreSlim gate=new(1,1);
    internal async Task<OwnerOfferAccepted> ApproveAsync(SyncBootstrapProfile p,OwnerPairingApproval approval,
        ActiveSyncEpoch epoch,string token,CancellationToken ct)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var lease=generation()??throw new InvalidOperationException("Vault is locked.");
            void Check(){ct.ThrowIfCancellationRequested();epoch.RequireCurrent();if(generation()!=lease)throw new InvalidOperationException("Vault session changed.");}
            p.Validate();Check();
            if(p.Role!="owner"||p.Epoch!=epoch.Epoch||approval.RequestId==Guid.Empty||approval.Subject==Guid.Empty||
                approval.Role is not("viewer" or "editor")||approval.Fingerprint.Length!=64||
                approval.Fingerprint.Any(c=>c is not(>='0' and <='9' or >='a' and <='f')))throw new InvalidDataException();
            var identityJson=await readIdentity().ConfigureAwait(false)??throw new InvalidDataException();Check();
            var identity=JsonSerializer.Deserialize(identityJson,PairingJson.Default.LocalPairingRequest)??throw new InvalidDataException();
            if(identity.Origin!=p.Origin||identity.Vault!=p.Vault||identity.RecipientPrivateKey is null)throw new InvalidDataException();
            using var signing=DeviceEnrollmentWorkflow.SigningKey(identity);
            var pairing=new DevicePairingClient(http,version);
            var review=await pairing.ReviewAsync(p.Validate(),approval.RequestId,approval.Fingerprint,token,ct,2).ConfigureAwait(false);Check();
            if(review.OwnerDevice!=p.OwnerDevice||review.Fingerprint!=approval.Fingerprint||review.RecipientKey is null)throw new InvalidDataException();
            await pairing.DecideAsync(p.Validate(),approval.RequestId,approval.Fingerprint,review,true,signing,token,ct,2).ConfigureAwait(false);Check();
            var json=await read().ConfigureAwait(false);Check();
            var state=json is null?null:JsonSerializer.Deserialize(json,OwnerOfferJson.Default.ProtectedOwnerOffer)??throw new InvalidDataException();
            if(state is not null&&(state.Profile!=p||state.Approval!=approval||state.ExpiresAt!=review.ExpiresAt))throw new InvalidDataException("Existing approved offer cannot be replaced.");
            if(state is null)
            {
                var sender=Convert.FromBase64String(identity.RecipientPrivateKey);var secret=RandomNumberGenerator.GetBytes(32);
                try
                {
                    if(Base64Url.EncodeToString(hpke.PublicKey(sender))!=p.OwnerRecipientKey)throw new InvalidDataException("Owner sender trust changed.");
                    var scope=new PairingEpochScope(p.Origin,p.Vault,approval.RequestId,review.Challenge,review.ExpiresAt,p.OwnerDevice,p.Epoch,approval.Fingerprint);
                    byte[]? packet=null;
                    epoch.WithKey(key=>packet=new PairingEpochBox(hpke).SealWithReceipt(scope,sender,DeviceEnrollmentWorkflow.Decode(review.RecipientKey,32),key,secret));
                    state=new(p,approval,review.ExpiresAt,new(p.Vault,approval.RequestId,p.Epoch,approval.Subject,approval.Role,
                        Base64Url.EncodeToString(packet!),Base64Url.EncodeToString(SHA256.HashData(secret))));
                    Check();await save(JsonSerializer.Serialize(state,OwnerOfferJson.Default.ProtectedOwnerOffer)).ConfigureAwait(false);Check();
                }finally {CryptographicOperations.ZeroMemory(sender);CryptographicOperations.ZeroMemory(secret);}
            }
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);timeout.CancelAfter(TimeSpan.FromSeconds(12));
            using var request=new HttpRequestMessage(HttpMethod.Post,new Uri(new Uri(p.Origin),"/sync/v1/pairing/offer"))
            {Content=JsonContent.Create(state.Offer,OwnerOfferJson.Default.OwnerEpochOffer)};
            request.Headers.Add("X-SecurePassword-Client-Version",version);request.Headers.Authorization=new AuthenticationHeaderValue("Bearer",token);
            using var response=await http.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,timeout.Token).ConfigureAwait(false);Check();
            if(response.StatusCode!=HttpStatusCode.OK)throw await PairingHttpException.FromAsync(response,timeout.Token).ConfigureAwait(false);
            using var answer=await SyncServerProbe.ReadBoundedJsonAsync(response,timeout.Token).ConfigureAwait(false);Check();
            var accepted=answer?.RootElement.Deserialize(OwnerOfferJson.Default.OwnerOfferAccepted)??throw new InvalidDataException();
            if(accepted.Device==Guid.Empty||accepted.Epoch!=p.Epoch)throw new InvalidDataException();
            return accepted;
        }
        finally {gate.Release();}
    }
}
