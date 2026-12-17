using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using SecurePassword.Views.Sync;
using Xunit;

namespace SecurePassword.Tests;

public sealed class EnrollmentWriterTests
{
    private static SyncBootstrapProfile Profile() => new("https://sync.example", Guid.NewGuid(), Guid.NewGuid(),
        System.Buffers.Text.Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32)), 1, "editor",
        "https://nonce.example", Guid.NewGuid().ToString("D"), 4);
    [Fact]
    public void RecoveryRejectsReusedKeyForeignPinAndMissingRecipient()
    {
        var p=Profile();var device=Guid.NewGuid();
        var previous=new EpochBinding(p.Vault,p.Epoch,new string('a',64),p.KeyBudget);
        var recovery=new AuthorityRecovery(p.AuthorityId,Guid.NewGuid().ToString("D"),Guid.NewGuid(),previous,
            previous with {Epoch=2,KeyId=new string('b',64)},[p.OwnerDevice,device]);
        recovery.Validate(p,device,previous.KeyId);
        foreach(var changed in new[]{recovery with {PreviousAuthorityId=Guid.NewGuid().ToString("D")},
            recovery with {AuthorityId=p.AuthorityId},recovery with {Next=recovery.Next with {KeyId=previous.KeyId}},
            recovery with {Devices=[p.OwnerDevice]},recovery with {Devices=[device,device,p.OwnerDevice]},
            recovery with {Next=recovery.Next with {Epoch=3}}})
            Assert.Throws<InvalidDataException>(()=>changed.Validate(p,device,previous.KeyId));
        Assert.Throws<InvalidDataException>(()=>recovery.Validate(p,device,new string('c',64)));
    }
    [Fact]
    public void ReviewedRecipientDigestBindsBothKeysRoleAndDeviceRegardlessOfOrdering()
    {
        static string Key(int length)=>System.Buffers.Text.Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(length));
        var owner=new EpochRecipient(Guid.NewGuid(),Key(91),Key(32),"owner");
        var editor=new EpochRecipient(Guid.NewGuid(),Key(91),Key(32),"editor");
        var digest=DeviceRotationWorkflow.RecipientDigest(new[]{owner,editor});
        Assert.Equal(digest,DeviceRotationWorkflow.RecipientDigest(new[]{editor,owner}));
        foreach(var changed in new[]{editor with {Device=Guid.NewGuid()},editor with {PublicKey=Key(91)},
            editor with {RecipientKey=Key(32)},editor with {Role="viewer"}})
            Assert.NotEqual(digest,DeviceRotationWorkflow.RecipientDigest(new[]{owner,changed}));
    }
    [Fact]
    public void OfflineRegistryVectorAndContext()
    {
        var vault=Guid.Parse("00000000-0000-4000-8000-000000000001");
        var owner=new EpochRecipient(Guid.Parse("00000000-0000-4000-8000-000000000002"),
            System.Buffers.Text.Base64Url.EncodeToString(new byte[91]),
            System.Buffers.Text.Base64Url.EncodeToString(new byte[32]),"owner");
        var roster=DeviceRotationWorkflow.RecipientDigest([owner]);
        var digest=DeviceRotationWorkflow.OperationDigest(vault,1,3,null,null,roster);
        Assert.Equal("70306ccb53f2d2073ec693ed8838abea002bf9e7bd2ff19957c27794e3e65dfc",digest);
        var target=Guid.NewGuid();
        var recovery=DeviceRotationWorkflow.OperationDigest(vault,1,3,null,target.ToString("D"),roster);
        Assert.NotEqual(digest,recovery);
        Assert.NotEqual(recovery,DeviceRotationWorkflow.OperationDigest(vault,1,3,target,null,roster));
        Assert.NotEqual(recovery,DeviceRotationWorkflow.OperationDigest(vault,1,3,null,Guid.NewGuid().ToString("D"),roster));
        Assert.Throws<InvalidDataException>(()=>DeviceRotationWorkflow.RecipientDigest([owner,owner]));
    }
    [Fact]
    public void ProtectedEpochAdoptionCannotReplaceBootstrapTrustRoot()
    {
        var root=Profile();var next=root with {Epoch=2};
        var state=new ProtectedEnrollmentState(Guid.NewGuid(),Guid.NewGuid(),2,"",new string('a',43),Guid.NewGuid(),Guid.NewGuid(),new string('a',43),Guid.NewGuid())
        {ActiveProfile=next,BootstrapBinding=DeviceEnrollmentWorkflow.TrustBinding(root),TrustBinding=DeviceEnrollmentWorkflow.TrustBinding(next)};
        string Encode(ProtectedEnrollmentState s)=>JsonSerializer.Serialize(s,EnrollmentJson.Default.ProtectedEnrollmentState);
        Assert.Equal(next,DeviceEnrollmentWorkflow.ResolveProfile(root,Encode(state)));
        var substituted=next with {OwnerRecipientKey=System.Buffers.Text.Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32))};
        Assert.Throws<InvalidDataException>(()=>DeviceEnrollmentWorkflow.ResolveProfile(root,Encode(state with {ActiveProfile=substituted,
            TrustBinding=DeviceEnrollmentWorkflow.TrustBinding(substituted)})));
        Assert.Throws<InvalidDataException>(()=>DeviceEnrollmentWorkflow.ResolveProfile(root,Encode(state with {BootstrapBinding=new string('0',64)})));
    }
    [Fact]
    public void EpochCommitmentIsDerivedAndLeaseChangeDestroysAccess()
    {
        var bytes = RandomNumberGenerator.GetBytes(32); long? generation = 1;
        using var epoch = new ActiveSyncEpoch(bytes, 1, () => generation, 1);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(bytes)), epoch.KeyCommitment);
        bytes.AsSpan().Clear();
        epoch.WithKey(value => Assert.NotEqual(new byte[32], value.ToArray()));
        generation = 2;
        Assert.Throws<InvalidOperationException>(epoch.RequireCurrent);
        generation = 1;
        Assert.Throws<InvalidOperationException>(epoch.RequireCurrent);
    }
    [Theory]
    [InlineData("http://sync.example")]
    [InlineData("https://sync.example/path")]
    [InlineData("https://user@sync.example")]
    public void BootstrapRejectsNonCanonicalTrustOrigin(string origin) =>
        Assert.ThrowsAny<Exception>(() => (Profile() with { Origin = origin }).Validate());

    [Theory]
    [InlineData("authority")]
    [InlineData("key")]
    [InlineData("epoch")]
    [InlineData("budget")]
    [InlineData("writer")]
    public async Task WriterRejectsChangedAuthorityBindingBeforeLedgerProvision(string changed)
    {
        var p = Profile(); long? generation = 1;
        using var epoch = new ActiveSyncEpoch(RandomNumberGenerator.GetBytes(32), 1, () => generation, 1);
        string? stored = null;
        var directory = Path.Combine(Path.GetTempPath(), "sp056-writer-" + Guid.NewGuid().ToString("N"));
        using var http = new HttpClient(new Handler(async request =>
        {
            Assert.Equal("nonce.example", request.RequestUri!.Host);
            Assert.Equal("Bearer", request.Headers.Authorization!.Scheme);
            var body = await request.Content!.ReadFromJsonAsync(WriterJson.Default.RegisterNonceWriter);
            Assert.Equal(epoch.KeyCommitment, body!.KeyId);
            Assert.NotNull(stored); // Recovery request ID is durable before POST.
            var answer = new RegisteredNonceWriter(p.AuthorityId,p.Vault,1,epoch.KeyCommitment,4,1);
            answer = changed switch
            {
                "authority" => answer with { AuthorityId = Guid.NewGuid().ToString("D") },
                "key" => answer with { KeyId = new string('0',64) },
                "epoch" => answer with { Epoch = 2 },
                "budget" => answer with { Budget = 5 },
                _ => answer with { Writer = 0 },
            };
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(answer, WriterJson.Default.RegisteredNonceWriter) };
        }));
        var session = new NonceWriterSession(http,"1.2.0",directory,() => Task.FromResult(stored),
            value => { stored = value; return Task.CompletedTask; });
        await Assert.ThrowsAnyAsync<Exception>(() => session.OpenAsync(p,Guid.NewGuid(),epoch,_ => Task.FromResult<string?>(new string('a',43)),default));
        Assert.False(Directory.Exists(directory));
        await Assert.ThrowsAnyAsync<Exception>(async () => await session.ReserveAsync(default));
    }
    [Fact]
    public async Task LockDuringWriterResponseCannotPublishWriterOrLedger()
    {
        var p = Profile(); long? generation = 1;string? stored = null;
        using var epoch = new ActiveSyncEpoch(RandomNumberGenerator.GetBytes(32),1,() => generation,1);
        var directory = Path.Combine(Path.GetTempPath(),"sp056-writer-" + Guid.NewGuid().ToString("N"));
        using var http = new HttpClient(new Handler(_ =>
        {
            generation = null;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            { Content = JsonContent.Create(new RegisteredNonceWriter(p.AuthorityId,p.Vault,1,epoch.KeyCommitment,4,1),WriterJson.Default.RegisteredNonceWriter) });
        }));
        var session = new NonceWriterSession(http,"1.2.0",directory,() => Task.FromResult(stored),value => {stored=value;return Task.CompletedTask;});
        await Assert.ThrowsAsync<InvalidOperationException>(() => session.OpenAsync(p,Guid.NewGuid(),epoch,_ => Task.FromResult<string?>(new string('a',43)),default));
        Assert.False(Directory.Exists(directory));
    }
    private sealed class Handler(Func<HttpRequestMessage,Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken ct) => send(request);
    }
}
