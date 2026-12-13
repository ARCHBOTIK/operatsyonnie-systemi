using System.Buffers.Text;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using SecurePassword.SyncStorage;
using SecurePassword.Views.Sync;

namespace SecurePassword.NativeHpkeInterop;

internal static class RotationInteropCheck
{
    private sealed class Participant
    {
        internal string? Identity,State,Journal,Writer;
        internal SyncBootstrapProfile Profile=null!;
        internal Guid Device;
        internal DeviceEnrollmentWorkflow Engine=null!;
        internal DeviceRotationWorkflow Rotation=null!;
    }
    internal static async Task Run(IAuthenticatedHpke hpke,string script)
    {
        var start=new ProcessStartInfo("node"){RedirectStandardInput=true,RedirectStandardOutput=true,UseShellExecute=false};start.ArgumentList.Add(script);
        using var server=Process.Start(start)??throw new InvalidOperationException();
        var directory=Directory.CreateTempSubdirectory("sp056-real-rotation-");
        using var timeout=new CancellationTokenSource(TimeSpan.FromMinutes(2));var ct=timeout.Token;
        long? generation=1;string? bootstrap=null;var clients=new List<Participant>();
        try
        {
            var input=new OwnerBootstrapRequest("https://sync.example",Guid.NewGuid(),Guid.NewGuid(),"shared","https://nonce.example",Guid.NewGuid().ToString("D"),4);
            var bundle=await OwnerBootstrap.CreateAsync(input,hpke,()=>Task.FromResult(false),v=>{bootstrap=v;return Task.CompletedTask;},()=>generation,ct);
            await server.StandardInput.WriteLineAsync(JsonSerializer.Serialize(new{synthetic=true,localNonce=true,authorityId=input.AuthorityId,origin=input.Origin,
                owner=JsonSerializer.SerializeToElement(bundle.Genesis,BootstrapJson.Default.OwnerGenesis)}));
            using var ready=JsonDocument.Parse(await server.StandardOutput.ReadLineAsync(ct)??throw new InvalidDataException());
            if(ready.RootElement.GetProperty("authorityId").GetString()!=input.AuthorityId)throw new InvalidDataException();
            using var http=new HttpClient(new Transport(new Uri($"http://127.0.0.1:{ready.RootElement.GetProperty("port").GetInt32()}")));
            async Task Command(object value){await server.StandardInput.WriteLineAsync(JsonSerializer.Serialize(value));if(await server.StandardOutput.ReadLineAsync(ct)!="ok")throw new InvalidDataException();}
            Participant Client(SyncBootstrapProfile p,string? identity=null,string? state=null)
            {
                var c=new Participant{Profile=p,Identity=identity,State=state};
                c.Engine=new(http,"1.2.0",hpke,()=>Task.FromResult(c.Identity),()=>Task.FromResult(c.State),v=>{c.State=v;return Task.CompletedTask;},()=>generation);
                c.Rotation=new(http,"1.2.0",hpke,()=>Task.FromResult(c.Identity),()=>Task.FromResult(c.Journal),v=>{c.Journal=v;return Task.CompletedTask;},(p,t)=>c.Engine.CredentialAsync(p,t),()=>generation);
                clients.Add(c);return c;
            }
            var owner=Client(bundle.Profile,JsonSerializer.Serialize(bundle.Identity,PairingJson.Default.LocalPairingRequest),JsonSerializer.Serialize(bundle.State,EnrollmentJson.Default.ProtectedEnrollmentState));
            Participant Restart(Participant old)
            {old.Engine.Dispose();var fresh=Client(old.Profile,old.Identity,old.State);fresh.Device=old.Device;fresh.Journal=old.Journal;fresh.Writer=old.Writer;return fresh;}
            owner.Device=(await owner.Engine.EnrollAsync(owner.Profile,ct)).Device;
            async Task<Participant> Join(bool loseOffer=false)
            {
                var c=Client(bundle.Profile with{Role="editor"});
                var transport=new DevicePairingClient(http,"1.2.0");
                var pair=new DevicePairingWorkflow(transport,()=>Task.FromResult(c.Identity),v=>{c.Identity=v;return Task.CompletedTask;},hpke);
                var scope=c.Profile.Validate();var progress=(await pair.UpdateAsync(scope,ct))!;
                var fingerprint=DevicePairingClient.Fingerprint(progress.Challenge.PublicKey,progress.Challenge.RecipientKey);
                var token=await owner.Engine.CredentialAsync(owner.Profile,ct)??throw new InvalidDataException();
                string? offerState=null;
                OwnerEnrollmentWorkflow Publisher()=>new(http,"1.2.0",hpke,()=>Task.FromResult(owner.Identity),()=>Task.FromResult(offerState),
                    v=>{offerState=v;return Task.CompletedTask;},()=>generation);
                var approval=new OwnerPairingApproval(progress.Challenge.RequestId,fingerprint,Guid.NewGuid(),"editor");
                if(loseOffer)
                {
                    await Command(new{lose="/sync/v1/pairing/offer"});
                    try{await Publisher().ApproveAsync(owner.Profile,approval,owner.Engine.Active!,token,ct);throw new InvalidOperationException("Lost owner offer not observed");}catch(HttpRequestException){}
                }
                await Publisher().ApproveAsync(owner.Profile,approval,owner.Engine.Active!,token,ct);
                c.Device=(await c.Engine.EnrollAsync(c.Profile,ct)).Device;return c;
            }
            var survivor=await Join(true);var victim=await Join();
            var writer=new NonceWriterSession(http,"1.2.0",directory.FullName,()=>Task.FromResult(survivor.Writer),v=>{survivor.Writer=v;return Task.CompletedTask;});
            await writer.OpenAsync(survivor.Profile,survivor.Device,survivor.Engine.Active!,t=>survivor.Engine.CredentialAsync(survivor.Profile,t),ct);
            var first=await writer.ReserveAsync(ct);
            if(first.Length!=12)throw new InvalidDataException();
            await Command(new{lose="/writers/advance"});
            try{await writer.ReserveAsync(ct);throw new InvalidOperationException("Lost authority response released nonce");}catch(NonceReservationUnavailableException){}
            try{await writer.ReserveAsync(ct);throw new InvalidOperationException("Uncertain counter guessed");}catch(NonceReservationUnavailableException){}
            if(JsonSerializer.Deserialize(survivor.Writer!,WriterJson.Default.ProtectedNonceWriter)?.Failed!=true)throw new InvalidDataException("Writer failure was not durable");
            var snapshot=await owner.Rotation.InspectAsync(owner.Profile,ct);
            var oldCommitment=owner.Engine.Active!.KeyCommitment;
            await owner.Rotation.BeginOwnerAsync(owner.Profile,owner.Device,snapshot.Version,victim.Device,owner.Engine.Active!,ct);
            await Command(new{lose="/sync/v1/rotation/begin"});
            try{await owner.Rotation.ResumeOwnerAsync(owner.Profile,owner.Device,owner.Engine,ct);throw new InvalidOperationException("Lost begin reply not observed");}catch(HttpRequestException){}
            // A second instance retains identity and credentials but has lost its journal.
            // Only the original participant can subsequently resume this operation.
            var missing = Client(owner.Profile, owner.Identity, owner.State);
            if (await missing.Rotation.ResumeOwnerAsync(owner.Profile, owner.Device, missing.Engine, ct) ||
                missing.Engine.Active is not null || missing.Journal is not null ||
                !(await missing.Rotation.InspectAsync(owner.Profile, ct)).Rotating)
                throw new InvalidOperationException("Missing journal bypassed the rotation barrier");
            owner=Restart(owner);
            try{await writer.ReserveAsync(ct);throw new InvalidOperationException("Retired key reserved nonce");}catch(NonceReservationUnavailableException){}
            await owner.Rotation.ResumeOwnerAsync(owner.Profile,owner.Device,owner.Engine,ct);
            if (!(await owner.Rotation.InspectAsync(owner.Profile, ct)).Rotating || owner.Engine.Active is not null)
                throw new InvalidOperationException("Missing recipient receipt activated the new epoch");
            await Command(new{lose="/sync/v1/rotation/receipt"});
            try{await survivor.Rotation.CheckDeviceAsync(survivor.Profile,survivor.Device,survivor.Engine,ct);throw new InvalidOperationException("Lost rotation receipt not observed");}catch(HttpRequestException){}
            survivor=Restart(survivor);
            await survivor.Rotation.CheckDeviceAsync(survivor.Profile,survivor.Device,survivor.Engine,ct);
            await Command(new{lose="/sync/v1/rotation/activate"});
            try{await owner.Rotation.ResumeOwnerAsync(owner.Profile,owner.Device,owner.Engine,ct);throw new InvalidOperationException("Lost activation not observed");}catch(HttpRequestException){}
            await owner.Rotation.ResumeOwnerAsync(owner.Profile,owner.Device,owner.Engine,ct);
            owner.Profile=DeviceEnrollmentWorkflow.ResolveProfile(bundle.Profile,owner.State);
            await survivor.Rotation.CheckDeviceAsync(survivor.Profile,survivor.Device,survivor.Engine,ct);
            survivor.Profile=DeviceEnrollmentWorkflow.ResolveProfile(bundle.Profile with{Role="editor"},survivor.State);
            await survivor.Engine.EnrollAsync(survivor.Profile,ct);
            if(owner.Profile.Epoch!=2||survivor.Profile.Epoch!=2||owner.Engine.Active!.KeyCommitment==oldCommitment||
                owner.Engine.Active.KeyCommitment!=survivor.Engine.Active!.KeyCommitment)throw new InvalidDataException("Fresh confirmed keys differ");
            try{await victim.Engine.RefreshAsync(victim.Profile,ct);throw new InvalidOperationException("Revoked device refreshed");}catch(PairingHttpException e)when(e.Status==HttpStatusCode.Forbidden){}
            string? freshWriter=null;
            var nextWriter=new NonceWriterSession(http,"1.2.0",directory.FullName,()=>Task.FromResult(freshWriter),v=>{freshWriter=v;return Task.CompletedTask;});
            await nextWriter.OpenAsync(survivor.Profile,survivor.Device,survivor.Engine.Active!,t=>survivor.Engine.CredentialAsync(survivor.Profile,t),ct);
            string? otherState=null;
            var otherWriter=new NonceWriterSession(http,"1.2.0",directory.FullName,()=>Task.FromResult(otherState),v=>{otherState=v;return Task.CompletedTask;});
            await otherWriter.OpenAsync(survivor.Profile,survivor.Device,survivor.Engine.Active!,t=>survivor.Engine.CredentialAsync(survivor.Profile,t),ct);
            var nonces=new List<byte[]>();for(var i=0;i<3;i++)nonces.Add(await nextWriter.ReserveAsync(ct));
            if(nonces.Select(Convert.ToHexString).Distinct().Count()!=3)throw new InvalidDataException("Nonce reused");
            await otherWriter.ReserveAsync(ct); // Fourth key-wide use, despite a different writer slot.
            try{await otherWriter.ReserveAsync(ct);throw new InvalidOperationException("Aggregate budget exceeded");}catch(NonceReservationUnavailableException){}
            var secondCommitment=owner.Engine.Active!.KeyCommitment;
            var secondSnapshot=await owner.Rotation.InspectAsync(owner.Profile,ct);
            await owner.Rotation.BeginOwnerAsync(owner.Profile,owner.Device,secondSnapshot.Version,null,owner.Engine.Active!,ct);
            await owner.Rotation.ResumeOwnerAsync(owner.Profile,owner.Device,owner.Engine,ct);
            await survivor.Rotation.CheckDeviceAsync(survivor.Profile,survivor.Device,survivor.Engine,ct);
            await owner.Rotation.ResumeOwnerAsync(owner.Profile,owner.Device,owner.Engine,ct);
            await survivor.Rotation.CheckDeviceAsync(survivor.Profile,survivor.Device,survivor.Engine,ct);
            owner.Profile=DeviceEnrollmentWorkflow.ResolveProfile(bundle.Profile,owner.State);
            survivor.Profile=DeviceEnrollmentWorkflow.ResolveProfile(bundle.Profile with{Role="editor"},survivor.State);
            if(owner.Profile.Epoch!=3||survivor.Profile.Epoch!=3||owner.Engine.Active!.KeyCommitment==secondCommitment||
                owner.Engine.Active.KeyCommitment!=survivor.Engine.Active!.KeyCommitment)throw new InvalidDataException("Owner rekey without revoke failed");
            var recoverySnapshot=await owner.Rotation.InspectAsync(owner.Profile,ct);
            var replacement=Guid.NewGuid().ToString("D");
            await owner.Rotation.BeginOwnerAsync(owner.Profile,owner.Device,recoverySnapshot.Version,null,owner.Engine.Active!,ct,
                replacement,DeviceRotationWorkflow.RecipientDigest(recoverySnapshot.Recipients));
            var recovery=JsonSerializer.Deserialize(owner.Journal!,RotationJson.Default.ProtectedRotation)!.Recovery!;
            if(recovery.Devices.Contains(victim.Device)||recovery.Devices.Length!=2)throw new InvalidDataException();
            await survivor.Rotation.StageReceiverRecoveryAsync(survivor.Profile,survivor.Device,recovery,survivor.Engine.Active!,ct);
            await Command(new{recovery=JsonSerializer.SerializeToElement(recovery,RotationJson.Default.AuthorityRecovery)});
            owner=Restart(owner);survivor=Restart(survivor);
            await owner.Rotation.ResumeOwnerAsync(owner.Profile,owner.Device,owner.Engine,ct);
            await survivor.Rotation.CheckDeviceAsync(survivor.Profile,survivor.Device,survivor.Engine,ct);
            await Command(new{lose="/sync/v1/credentials/register"});
            try{await owner.Rotation.ResumeOwnerAsync(owner.Profile,owner.Device,owner.Engine,ct);throw new InvalidOperationException("Lost adoption not observed");}
            catch(HttpRequestException){}
            if(DeviceEnrollmentWorkflow.ResolveProfile(bundle.Profile,owner.State).AuthorityId!=input.AuthorityId)
                throw new InvalidDataException("A missing proof reply changed the pin.");
            owner=Restart(owner);
            await owner.Rotation.ResumeOwnerAsync(owner.Profile,owner.Device,owner.Engine,ct);
            await survivor.Rotation.CheckDeviceAsync(survivor.Profile,survivor.Device,survivor.Engine,ct);
            owner.Profile=DeviceEnrollmentWorkflow.ResolveProfile(bundle.Profile,owner.State);
            survivor.Profile=DeviceEnrollmentWorkflow.ResolveProfile(bundle.Profile with{Role="editor"},survivor.State);
            if(owner.Profile.Epoch!=4||survivor.Profile.Epoch!=4||owner.Profile.AuthorityId!=replacement||
                survivor.Profile.AuthorityId!=replacement||owner.Engine.Active!.KeyCommitment!=recovery.Next.KeyId||
                survivor.Engine.Active!.KeyCommitment!=recovery.Next.KeyId)throw new InvalidDataException("Recovery was not bound to the new key.");
            string? recoveredWriter=null;
            var recovered=new NonceWriterSession(http,"1.2.0",directory.FullName,()=>Task.FromResult(recoveredWriter),v=>{recoveredWriter=v;return Task.CompletedTask;});
            await recovered.OpenAsync(owner.Profile,owner.Device,owner.Engine.Active!,t=>owner.Engine.CredentialAsync(owner.Profile,t),ct);
            await recovered.ReserveAsync(ct);
            Console.WriteLine("PASS owner bootstrap, 3 clients, v2 enrollment, external writer/ledger, lost replies, exact recipients, HPKE receipts, revoke, budget and fresh pin recovery across two DynamoDB Local tables");
            Console.WriteLine("NOT VERIFIED: platform SecureStorage, Android native interop, AWS infrastructure guarantees or independent SP-012 review");
        }
        finally
        {
            foreach(var c in clients)c.Engine.Dispose();bootstrap=null;
            if(!server.HasExited){await server.StandardInput.WriteLineAsync("{\"stop\":true}");if(!server.WaitForExit(5000)){server.Kill(true);server.WaitForExit();}}
            directory.Delete(true);
        }
    }
    private sealed class Transport(Uri target):HttpMessageHandler
    {
        private readonly HttpMessageInvoker inner=new(new HttpClientHandler{AllowAutoRedirect=false,UseProxy=false,UseCookies=false});
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken ct)
        {if(request.RequestUri!.Scheme!="https"||request.RequestUri.Host is not("sync.example" or "nonce.example"))throw new InvalidDataException();request.RequestUri=new Uri(target,request.RequestUri.PathAndQuery);return inner.SendAsync(request,ct);}
        protected override void Dispose(bool disposing){if(disposing)inner.Dispose();base.Dispose(disposing);}
    }
}
