using System.Net;
using System.Net.Http.Json;
using SecurePassword.SyncStorage;
using Xunit;

namespace SecurePassword.Tests;

public sealed class HttpNonceReservationAnchorTests
{
    private readonly NonceWriterBinding binding = new(Guid.NewGuid(), 1, new string('a', 64), 13, 30);
    private readonly string pin = Guid.NewGuid().ToString("D");
    private sealed class Handler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => Task.FromResult(respond(request));
    }
    private NonceAdvanceReply Reply() => new(pin, binding.Vault, binding.Epoch, binding.KeyId, binding.Writer, binding.Budget, 1);
    private HttpNonceReservationAnchor Open(HttpClient client, string? token = "synthetic") =>
        new(new Uri("https://nonce.example"), pin, "1.2.0", _ => Task.FromResult(token), client);

    [Fact]
    public void FreshCredentialAndExactAuthorityBindingAreRequiredForEveryAdvance()
    {
        var calls = 0;
        using var client = new HttpClient(new Handler(request =>
        {
            calls++;
            Assert.Equal("https://nonce.example/writers/advance", request.RequestUri!.AbsoluteUri);
            Assert.Equal("Bearer synthetic", request.Headers.Authorization!.ToString());
            return new(HttpStatusCode.OK) { Content = JsonContent.Create(Reply()) };
        }));
        using var anchor = Open(client);
        anchor.Advance(binding, 0);
        using var missing = Open(client, null);
        Assert.Throws<NonceReservationUnavailableException>(() => missing.Advance(binding, 0));
        Assert.Equal(1, calls);
    }

    [Fact]
    public void WrongPinEpochWriterKeyBudgetOrCounterCannotReleaseANonce()
    {
        var exact = Reply();
        foreach (var reply in new[] { exact with { AuthorityId = Guid.NewGuid().ToString("D") }, exact with { Epoch = 2 },
            exact with { Writer = 14 }, exact with { KeyId = new string('b', 64) }, exact with { Budget = 31 }, exact with { Counter = 2 } })
        {
            using var client = new HttpClient(new Handler(_ => new(HttpStatusCode.OK) { Content = JsonContent.Create(reply) }));
            using var anchor = Open(client);
            Assert.Throws<NonceReservationUnavailableException>(() => anchor.Advance(binding, 0));
        }
    }

    [Fact]
    public void NetworkLossAndUnavailableAuthorityFailClosed()
    {
        foreach (var status in new[] { HttpStatusCode.ServiceUnavailable, HttpStatusCode.Forbidden, HttpStatusCode.Redirect })
        {
            using var client = new HttpClient(new Handler(_ => new(status)));
            using var anchor = Open(client);
            Assert.Throws<NonceReservationUnavailableException>(() => anchor.Advance(binding, 0));
        }
        using var lost = new HttpClient(new Handler(_ => throw new HttpRequestException("synthetic loss")));
        using var lostAnchor = Open(lost);
        Assert.Throws<NonceReservationUnavailableException>(() => lostAnchor.Advance(binding, 0));
    }
}
