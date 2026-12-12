using System.Buffers.Text;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using SecurePassword.Views.Sync;
using Xunit;

namespace SecurePassword.Tests;

public sealed class DevicePairingSecurityTests
{
    private static readonly PairingOrigin Scope = PairingOrigin.Parse("https://sync.example", Guid.NewGuid());
    private static readonly string Recipient = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

    private sealed class Handler(Func<HttpRequestMessage, Task<object>> respond) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            new(HttpStatusCode.OK) { Content = JsonContent.Create(await respond(request)) };
    }

    private static PairingChallenge Challenge(ECDsa key, Guid id, string? recipient = null) => new(
        recipient is null ? 1 : 2, Scope.Origin, Scope.Vault, id, DevicePairingClient.PublicKey(key),
        Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32)), DateTimeOffset.UtcNow.AddMinutes(2).ToUnixTimeMilliseconds(), recipient);

    [Fact]
    public async Task V2WorkflowPersistsIdentityAndResumesWithTheSameBoundKeys()
    {
        string? stored = null;
        var challengeCalls = 0;
        PairingChallenge? challenge = null;
        using var http = new HttpClient(new Handler(async request =>
        {
            using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync());
            var root = body.RootElement;
            Assert.Equal(2, root.GetProperty("version").GetInt32());
            if (request.RequestUri!.AbsolutePath.EndsWith("challenge"))
            {
                challengeCalls++;
                Assert.Equal(Recipient, root.GetProperty("recipientKey").GetString());
                challenge = new(2, Scope.Origin, Scope.Vault, root.GetProperty("requestId").GetGuid(),
                    root.GetProperty("publicKey").GetString()!, Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32)),
                    DateTimeOffset.UtcNow.AddMinutes(2).ToUnixTimeMilliseconds(), Recipient);
                return challenge;
            }
            return new PairingResponse(2, Scope.Vault, challenge!.RequestId, "approval_recorded", challenge.ExpiresAt);
        }));
        var transport = new DevicePairingClient(http, "1.2.0");
        DevicePairingWorkflow Workflow() => new(transport, () => Task.FromResult(stored), value => { stored = value; return Task.CompletedTask; });
        var first = await Workflow().UpdateAsync(Scope, default, Recipient);
        var saved = stored;
        var second = await Workflow().UpdateAsync(null, default, Recipient);
        Assert.Equal(first, second);
        Assert.Equal(saved, stored);
        Assert.Equal(1, challengeCalls);
        Assert.Equal("approval_recorded", first!.Status.State); // No credential/grant returned.
        await Assert.ThrowsAsync<InvalidDataException>(() => Workflow().UpdateAsync(null, default,
            Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32))));
    }

    [Fact]
    public async Task SubstitutedRecipientKeyAndProtocolDowngradeAreRejectedBeforeProof()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var id = Guid.NewGuid();
        foreach (var challenge in new[] { Challenge(key, id), Challenge(key, id,
            Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32))) })
        {
            using var http = new HttpClient(new Handler(_ => Task.FromResult<object>(challenge)));
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                new DevicePairingClient(http, "1.2.0").BeginAsync(Scope, id, key, default, Recipient));
        }
    }

    [Fact]
    public async Task WrongFingerprintAndExpiredChallengeCannotBeApproved()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var challenge = Challenge(key, Guid.NewGuid(), Recipient);
        var review = new PairingReview(2, Scope.Origin, Scope.Vault, challenge.RequestId, challenge.PublicKey,
            challenge.Challenge, challenge.ExpiresAt, Guid.NewGuid(), new string('0', 64), Recipient);
        var calls = 0;
        using var http = new HttpClient(new Handler(_ => { calls++; return Task.FromResult<object>(review); }));
        var transport = new DevicePairingClient(http, "1.2.0");
        await Assert.ThrowsAsync<InvalidDataException>(() => transport.DecideAsync(Scope, challenge.RequestId,
            review.Fingerprint, review, true, key, "synthetic", default, 2));
        var expired = challenge with { ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(-1).ToUnixTimeMilliseconds() };
        await Assert.ThrowsAsync<InvalidDataException>(() => transport.ProveAsync(Scope, expired, key, default, Recipient));
        Assert.Equal(0, calls);
        Assert.NotEqual(DevicePairingClient.Fingerprint(challenge.PublicKey),
            DevicePairingClient.Fingerprint(challenge.PublicKey, Recipient));
    }

    [Fact]
    public async Task ExpirationDuringNetworkResponseCannotBeShownAsApproval()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var challenge = Challenge(key, Guid.NewGuid(), Recipient) with
        { ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(1).ToUnixTimeMilliseconds() };
        using var http = new HttpClient(new Handler(async _ =>
        {
            var remaining = challenge.ExpiresAt - DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            if (remaining > 0) await Task.Delay(TimeSpan.FromMilliseconds(remaining + 25));
            return new PairingResponse(2, Scope.Vault, challenge.RequestId, "approval_recorded", challenge.ExpiresAt);
        }));
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            new DevicePairingClient(http, "1.2.0").ProveAsync(Scope, challenge, key, default, Recipient));
    }

    [Fact]
    public async Task FailedProtectedSaveDoesNotStartANetworkRequest()
    {
        var calls = 0;
        using var http = new HttpClient(new Handler(_ => { calls++; throw new InvalidOperationException(); }));
        var workflow = new DevicePairingWorkflow(new(http, "1.2.0"), () => Task.FromResult<string?>(null),
            _ => throw new IOException("Synthetic protected storage failure."));
        await Assert.ThrowsAsync<IOException>(() => workflow.UpdateAsync(Scope, default, Recipient));
        Assert.Equal(0, calls);
    }
}
