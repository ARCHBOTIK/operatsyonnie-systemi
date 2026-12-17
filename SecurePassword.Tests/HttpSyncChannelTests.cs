using System.Net;
using System.Text;
using System.Text.Json;
using SecurePassword.SyncStorage;
using Xunit;

namespace SecurePassword.Tests;

public sealed class HttpSyncChannelTests : IDisposable
{
    private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory("sp-http-channel-");
    private readonly SyncScope scope = new(new Uri("https://sync.example"), Guid.NewGuid(), Guid.NewGuid());
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    [Theory]
    [InlineData("http://127.0.0.1")]
    [InlineData("https://sync.example/path")]
    [InlineData("https://sync.example?query=value")]
    [InlineData("https://user:password@sync.example")]
    [InlineData("https://sync.example:0")]
    public void OrdinaryClientsRequireAnHttpsOrigin(string address) =>
        Assert.Throws<ArgumentException>(() => new HttpSyncChannel(scope with { Origin = new Uri(address) },
            1, "1.2.0", _ => Task.FromResult("fixture")));

    [Fact]
    public async Task LostReceiptReplaysExactSavedBytesAndReadsTheCurrentCredential()
    {
        var journal = Open();
        journal.CommitLocal(Revision());
        var batch = Assert.IsType<PendingSyncBatch>(journal.PreparePush());
        var requests = new List<byte[]>();
        var keys = new List<string>();
        var tokens = new List<string?>();
        int credentialReads = 0;
        using var channel = Channel(async (request, ct) =>
        {
            Assert.Equal(new Uri(scope.Origin, $"/sync/v1/vaults/{scope.Vault:D}/changes"), request.RequestUri);
            Assert.Equal("1.2.0", Assert.Single(request.Headers.GetValues("X-SecurePassword-Client-Version")));
            Assert.Equal("application/json", request.Content!.Headers.ContentType!.MediaType);
            requests.Add(await request.Content.ReadAsByteArrayAsync(ct));
            keys.Add(Assert.Single(request.Headers.GetValues("Idempotency-Key")));
            tokens.Add(request.Headers.Authorization?.Parameter);
            if (requests.Count == 1) throw new IOException("Synthetic lost response.");
            return Reply(new SyncPushReceipt(batch.BatchId, batch.Operations));
        }, _ => Task.FromResult("fixture-" + ++credentialReads));

        await Assert.ThrowsAsync<IOException>(() => channel.SendAsync(batch, default));
        var resumed = Assert.IsType<PendingSyncBatch>(Open().PreparePush());
        var receipt = await channel.SendAsync(resumed, default);
        Assert.Equal(1, journal.PendingCount);
        Assert.True(journal.ConfirmPush(receipt));
        Assert.Equal(0, Open().PendingCount);
        Assert.All(requests, bytes => Assert.Equal(batch.Body, bytes));
        Assert.All(keys, key => Assert.Equal(batch.BatchId.ToString("D"), key));
        Assert.Equal(new[] { "fixture-1", "fixture-2" }, tokens);
    }

    [Fact]
    public async Task IncorrectReceiptLeavesTheJournalPending()
    {
        var journal = Open();
        journal.CommitLocal(Revision());
        var batch = Assert.IsType<PendingSyncBatch>(journal.PreparePush());
        using var channel = Channel((_, _) => Task.FromResult(Reply(new SyncPushReceipt(Guid.NewGuid(), batch.Operations))));
        await Assert.ThrowsAsync<InvalidDataException>(() => new SyncExchange(journal, channel, _ => { }).RunAsync());
        Assert.Equal(batch.Body, Open().PreparePush()!.Body);
        Assert.Equal(1, journal.PendingCount);
    }

    [Theory]
    [InlineData("{\"schemaVersion\":1,\"changes\":[],\"cursor\":\"page\"}")]
    [InlineData("{\"schemaVersion\":1,\"changes\":[],\"cursor\":\"page\",\"hasMore\":true}")]
    [InlineData("{\"schemaVersion\":2,\"changes\":[],\"cursor\":\"page\",\"hasMore\":false}")]
    [InlineData("{\"schemaVersion\":1,\"changes\":[],\"cursor\":\"../page\",\"hasMore\":false}")]
    [InlineData("{\"schemaVersion\":1,\"changes\":[],\"cursor\":\"page\",\"hasMore\":false,\"extra\":true}")]
    [InlineData("{\"schemaVersion\":1,\"changes\":null,\"cursor\":\"page\",\"hasMore\":false}")]
    [InlineData("{\"schemaVersion\":")]
    public async Task MalformedPagesCannotAdvanceTheJournal(string body)
    {
        int calls = 0;
        using var channel = Channel((_, _) => { calls++; return Task.FromResult(Text(body)); });
        var journal = Open();
        await Assert.ThrowsAsync<InvalidDataException>(() => new SyncExchange(journal, channel, _ => { }).RunAsync());
        Assert.Null(journal.ReadPendingAcknowledgement());
        Assert.Equal(1, calls); // No ACK for an invalid page.
    }

    [Fact]
    public async Task APageForAnotherEpochIsRejectedBeforeAuthenticationOrPersistence()
    {
        var revision = Revision() with { KeyEpoch = 2 };
        using var channel = Channel((_, _) => Task.FromResult(Reply(new SyncPullPage(1, [revision], "page", false))));
        var journal = Open();
        bool authenticated = false;
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            new SyncExchange(journal, channel, _ => authenticated = true).RunAsync());
        Assert.False(authenticated);
        Assert.Empty(journal.ReadHeads(revision.RecordId));
        Assert.Null(journal.ReadPendingAcknowledgement());
    }

    [Theory]
    [InlineData(410, "application/json", "cursor_expired")]
    [InlineData(410, "application/problem+json", "invalid_cursor")]
    [InlineData(403, "application/problem+json", "cursor_expired")]
    [InlineData(503, "application/problem+json", "cursor_expired")]
    public async Task UnverifiedExpiryPreservesPendingAck(int status, string media, string code)
    {
        var journal = Open();
        var pending = journal.CommitPull(new(1, [], "saved", false), _ => { });
        var body = JsonSerializer.Serialize(new { type = "about:blank", status = 410, code });
        using var channel = Channel((_, _) => Task.FromResult(new HttpResponseMessage((HttpStatusCode)status)
            { Content = new StringContent(body, Encoding.UTF8, media) }));
        var exchange = new SyncExchange(journal, channel, _ => { });
        if (media == "application/json")
            await Assert.ThrowsAsync<InvalidDataException>(() => exchange.RunAsync());
        else
            await Assert.ThrowsAsync<HttpRequestException>(() => exchange.RunAsync());
        Assert.Equal(pending, Open().ReadPendingAcknowledgement());
    }

    [Theory]
    [InlineData("\"requestId\":null")]
    [InlineData("\"requestId\":\"invalid\"")]
    [InlineData("\"title\":null")]
    [InlineData("\"title\":\"unknown\"")]
    [InlineData("\"extra\":1")]
    [InlineData("\"status\":410")]
    [InlineData("\"code\":\"cursor_expired\"")]
    public async Task CorruptExpiryCannotClearJournal(string field)
    {
        var journal = Open();
        var pending = journal.CommitPull(new(1, [], "saved", false), _ => { });
        var body = "{\"type\":\"about:blank\",\"status\":410,\"code\":\"cursor_expired\"," + field + "}";
        using var channel = Channel((_, _) => Task.FromResult(Text(body, HttpStatusCode.Gone)));
        await Assert.ThrowsAsync<InvalidDataException>(() => new SyncExchange(journal, channel, _ => { }).RunAsync());
        Assert.Equal(pending, Open().ReadPendingAcknowledgement());
    }

    [Theory]
    [InlineData(204, "", true)]
    [InlineData(410, "{\"type\":\"about:blank\",\"status\":410,\"code\":\"cursor_expired\",\"requestId\":\"00000000-0000-4000-8000-000000000001\"}", false)]
    [InlineData(410, "{\"type\":\"about:blank\",\"status\":410,\"code\":\"cursor_expired\",\"title\":\"cursor_expired\"}", false)]
    public async Task AcknowledgementsUseTheDurableIdAndCursor(int status, string body, bool committed)
    {
        var pending = new PendingSyncAcknowledgement("saved_cursor", Guid.NewGuid());
        using var channel = Channel(async (request, ct) =>
        {
            Assert.Equal(pending.IdempotencyKey.ToString("D"), Assert.Single(request.Headers.GetValues("Idempotency-Key")));
            Assert.Equal("{\"cursor\":\"saved_cursor\"}", await request.Content!.ReadAsStringAsync(ct));
            return Text(body, (HttpStatusCode)status);
        });
        Assert.Equal(committed ? AcknowledgementResult.Committed : AcknowledgementResult.CursorExpired,
            await channel.AcknowledgeAsync(pending, default));
    }

    [Theory]
    [InlineData(200)]
    [InlineData(307)]
    [InlineData(401)]
    [InlineData(403)]
    [InlineData(410)]
    [InlineData(503)]
    public async Task AnUnconfirmedAckCannotClearThePendingCursor(int status)
    {
        var journal = Open();
        var pending = journal.CommitPull(new(1, [], "page", false), _ => { });
        using var channel = Channel((_, _) => Task.FromResult(Text(
            "{\"type\":\"about:blank\",\"status\":410,\"code\":\"unavailable\",\"title\":\"unavailable\"}",
            (HttpStatusCode)status)));
        await Assert.ThrowsAsync<HttpRequestException>(() => new SyncExchange(journal, channel, _ => { }).RunAsync());
        Assert.Equal(pending, Open().ReadPendingAcknowledgement());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("0")]
    [InlineData("-1")]
    [InlineData("1, 2")]
    [InlineData("bad")]
    public async Task ThrottlingRequiresSinglePositiveSeconds(string? delay)
    {
        using var response = Text("{\"type\":\"about:blank\",\"status\":429,\"code\":\"rate_limited\"}", HttpStatusCode.TooManyRequests);
        if (delay is not null) response.Headers.TryAddWithoutValidation("Retry-After", delay);
        await Assert.ThrowsAsync<InvalidDataException>(() => HttpSyncChannel.ReadProblemAsync(response, default));
    }

    [Fact]
    public async Task EnrollmentThrottlePreservesServerDelay()
    {
        using var response = Text("{\"type\":\"about:blank\",\"status\":429,\"code\":\"rate_limited\"}", HttpStatusCode.TooManyRequests);
        response.Headers.Add("Retry-After", "55");
        var earliest = DateTimeOffset.UtcNow.AddSeconds(55);
        var failure = await Views.Sync.PairingHttpException.FromAsync(response, default);
        Assert.True(Assert.IsType<DateTimeOffset>(failure.Data["RetryAfter"]) >= earliest);
    }

    [Fact]
    public async Task ResponsesAreBoundedEvenWithoutContentLength()
    {
        using var channel = Channel((_, _) =>
        {
            var content = new StreamContent(new NonSeekableStream(new byte[4 * 1024 * 1024 + 1]))
                { Headers = { ContentType = new("application/json") } };
            Assert.Null(content.Headers.ContentLength);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content });
        });
        await Assert.ThrowsAsync<InvalidDataException>(() => channel.ReadAsync(default));
    }

    [Fact]
    public async Task CancellationAndInvalidCredentialsSendNothing()
    {
        int sends = 0;
        using var channel = Channel((_, _) => { sends++; throw new InvalidOperationException(); },
            _ => Task.FromResult("invalid\r\ncredential"));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => channel.ReadAsync(new CancellationToken(true)));
        await Assert.ThrowsAsync<InvalidDataException>(() => channel.ReadAsync(default));
        Assert.Equal(0, sends);
    }

    private HttpSyncChannel Channel(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send,
        Func<CancellationToken, Task<string>>? credential = null) =>
        new(scope, 1, "1.2.0", credential ?? (_ => Task.FromResult("fixture")), new HttpClient(new Handler(send)));
    private SyncJournal Open() => new(Path.Combine(directory.FullName, "journal.sqlite"), scope.Origin, scope.Vault, scope.Device);
    private static SyncRevision Revision() => new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), [], 1, "YQ");
    private static HttpResponseMessage Reply<T>(T value) => Text(JsonSerializer.Serialize(value, Json));
    private static HttpResponseMessage Text(string body, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8,
            (int)status >= 400 ? "application/problem+json" : "application/json") };
    private sealed class Handler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => send(request, ct);
    }

    private sealed class NonSeekableStream(byte[] bytes) : Stream
    {
        private readonly MemoryStream inner = new(bytes);
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) => inner.ReadAsync(buffer, ct);
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { if (disposing) inner.Dispose(); base.Dispose(disposing); }
    }
    public void Dispose() => directory.Delete(recursive: true);
}
