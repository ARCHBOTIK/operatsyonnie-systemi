using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using SecurePassword.SyncStorage;
using SyncPrototype;
using Wire = SecurePassword.SyncStorage.SyncRevision;
using PullPage = SecurePassword.SyncStorage.SyncPullPage;

var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
if (args is ["--problems"])
{
    var seen = new HashSet<int>();
    while (await Console.In.ReadLineAsync() is { } line)
    {
        using var sample = JsonDocument.Parse(line);
        var wire = sample.RootElement;
        var status = wire.GetProperty("status").GetInt32();
        using var response = new HttpResponseMessage((HttpStatusCode)status)
        {
            Content = new StringContent(wire.GetProperty("raw").GetString()!, System.Text.Encoding.UTF8,
                wire.GetProperty("media").GetString()!)
        };
        if (wire.GetProperty("retry").GetString() is { } retry) response.Headers.Add("Retry-After", retry);
        var problem = await HttpSyncChannel.ReadProblemAsync(response, default);
        Check(problem.Status == status, "problem status mismatch");
        seen.Add(status);
    }
    Check(seen.SetEquals([400,403,409,410,429,503]), "missing HTTP response");
    Console.WriteLine("PASS production Problem decoder");
    return;
}
var settings = JsonSerializer.Deserialize<Settings>(await Console.In.ReadLineAsync()
    ?? throw new InvalidOperationException("Missing test context."), options)!;
var loopback = new Uri(settings.Origin);
Check(loopback.Scheme == "http" && loopback.Host == "127.0.0.1", "fixture only permits IPv4 loopback");
if (args is ["stage-recovery", var stagePath])
{
    // Test-only process: manufacture a synthetic encrypted write, submit, then
    // behave as if killed after commit but before accepting the response.
    var fixtureKey = Convert.FromBase64String(settings.FixtureEpochKey ?? throw new InvalidOperationException("Missing fixture key."));
    try
    {
        var journal = new SyncJournal(stagePath, loopback, settings.Vault, settings.DeviceA);
        using var writerClient = new Client(loopback, settings.Vault, settings.DeviceA, settings.TokenA, fixtureKey, 1, options, journal);
        writerClient.Edit(Guid.NewGuid(), "note", "create", "synthetic-crash-recovery");
        var queued = journal.PreparePush() ?? throw new InvalidDataException("Missing durable push batch.");
        await writerClient.SendSaved(queued);
        Environment.Exit(41);
    }
    finally { CryptographicOperations.ZeroMemory(fixtureKey); }
}
if (args is ["resume-recovery", var resumePath])
{
    // No writer and no vault key in the restarted process: resend exact wire
    // bytes and idempotency key before draining the durable queue.
    var journal = new SyncJournal(resumePath, loopback, settings.Vault, settings.DeviceA);
    using var replayClient = new Client(loopback, settings.Vault, settings.DeviceA, settings.TokenA, [], 0, options, journal);
    Check(await replayClient.Push() == 1 && journal.PendingCount == 0, "queued mutation should survive restart");
    Console.WriteLine("PASS recovery ciphertext replay");
    return;
}
if (args is [var phase, var pagePath] && phase is "stage-receive" or "ack-then-exit" or "resume-receive" or "expired-receive"
    or "bad-problem" or "unknown-code" or "blocked-403" or "blocked-503")
{
    var fixtureKey = Convert.FromBase64String(settings.FixtureEpochKey ?? throw new InvalidOperationException("Missing fixture key."));
    try
    {
        var journal = new SyncJournal(pagePath, loopback, settings.Vault, settings.DeviceB);
        using var receiver = new Client(loopback, settings.Vault, settings.DeviceB, settings.TokenB, fixtureKey, 0, options, journal);
        if (phase == "stage-receive")
        {
            var page = await receiver.ReadPage();
            Check(page.Changes.Length == 1 && !page.HasMore, "expected one recovery revision");
            receiver.CommitPage(page);
            Check(receiver.SingleValue(page.Changes[0].RecordId) == "synthetic-crash-recovery", "verified recovery note");
            Environment.Exit(42); // After local publication, before acknowledgement.
        }
        Check(receiver.SingleValue(settings.RecoveryRecord) == "synthetic-crash-recovery", "reopened recovery note");
        var pendingAck = journal.ReadPendingAcknowledgement() ?? throw new InvalidDataException("Missing durable ACK.");
        if (phase is "bad-problem" or "unknown-code" or "blocked-403" or "blocked-503")
        {
            try { await receiver.Exchange(); throw new InvalidOperationException("Unverified ACK accepted"); }
            catch (InvalidDataException) when (phase is "bad-problem" or "unknown-code") { }
            catch (HttpRequestException e) when (phase == "blocked-" + (int?)e.StatusCode ||
                (phase == "unknown-code" && e.StatusCode == HttpStatusCode.Gone)) { }
            Check(journal.ReadPendingAcknowledgement() == pendingAck, "unconfirmed ACK changed");
            Console.WriteLine("PASS pending preserved");
            return;
        }
        if (phase == "expired-receive")
        {
            var replay = await receiver.Exchange();
            Check(replay.Read == 1 && journal.ReadPendingAcknowledgement() is null &&
                receiver.HeadCount(settings.RecoveryRecord) == 1, "expired ACK must reopen a deduplicated window");
            Check((await receiver.Exchange()).Read == 0, "fresh ACK did not advance");
            Console.WriteLine("PASS expired cursor recovered");
            return;
        }
        await receiver.SendAcknowledgement(pendingAck);
        if (phase == "ack-then-exit")
            Environment.Exit(43); // The API committed the ACK. The local receipt has not been consumed.
        Check(journal.FinishAcknowledgement(pendingAck), "expected to consume the durable ACK");
        Check((await receiver.ReadPage()).Changes.Length == 0, "server did not advance");
        Console.WriteLine("PASS durable page restored before acknowledgement");
        return;
    }
    finally { CryptographicOperations.ZeroMemory(fixtureKey); }
}
if (args.Length != 0) throw new InvalidOperationException("Unknown test command.");

var epochKey = RandomNumberGenerator.GetBytes(32);
try
{
    var directory = settings.ClientDirectory ?? throw new InvalidDataException("Missing fixture directory.");
    var journalA = new SyncJournal(Path.Combine(directory, "client-a.sqlite"), loopback, settings.Vault, settings.DeviceA);
    var journalB = new SyncJournal(Path.Combine(directory, "client-b.sqlite"), loopback, settings.Vault, settings.DeviceB);
    using var a = new Client(loopback, settings.Vault, settings.DeviceA, settings.TokenA, epochKey, 1, options, journalA);
    using var b = new Client(loopback, settings.Vault, settings.DeviceB, settings.TokenB, epochKey, 2, options, journalB);
    var record = Guid.NewGuid();
    a.Edit(record, "note", "create", "synthetic-entry-v1");
    var pending = await a.Push(replayBeforeAccept: true);
    var received = await b.Exchange();
    Check(pending == 1 && received.Read == 1 && b.SingleValue(record) == "synthetic-entry-v1", "create + replay with unchanged envelope");

    b.Edit(record, "note", "update", "synthetic-entry-v2");
    var edited = await b.Exchange();
    await a.Exchange();
    Check(edited.Sent == 1 && a.SingleValue(record) == "synthetic-entry-v2", "edit from the second client");

    a.Edit(record, "note", "update", "synthetic-offline-A");
    b.Edit(record, "note", "update", "synthetic-offline-B");
    Check(a.Pending == 1 && b.Pending == 1, "two disconnected edits are queued independently");
    await a.Push();
    await b.Push();
    await a.Pull();
    await b.Pull();
    Check(a.HeadCount(record) == 2 && b.HeadCount(record) == 2, "detected competing encryptions");

    a.Edit(record, "note", "resolve", "synthetic-resolved");
    await a.Push();
    await b.Pull();
    Check(b.SingleValue(record) == "synthetic-resolved", "resolved both parents");

    a.Edit(record, "note", "delete", null);
    await a.Push();
    await b.Pull(replayBeforeAck: true);
    Check(b.SingleValue(record) is null && b.HeadCount(record) == 1, "tombstone applied once before acknowledgement");

    Console.WriteLine("CONTROL revoke-b");
    Check(await Console.In.ReadLineAsync() == "revoked", "test authority revoked the enrolled device");
    await b.ExpectRevoked();
    b.Edit(Guid.NewGuid(), "note", "create", "synthetic-revoked-queue");
    try { await b.Exchange(); throw new InvalidOperationException("Revoked exchange succeeded"); }
    catch (HttpRequestException error) when (error.StatusCode == HttpStatusCode.Unauthorized) { }
    Check(b.Pending == 1, "revocation keeps the queued ciphertext local");
    await a.Pull();
    Console.WriteLine("PASS 8 fixture checks: two clients, rotation not tested");
}
finally { CryptographicOperations.ZeroMemory(epochKey); }

static void Check(bool condition, string name)
{
    if (!condition) throw new InvalidOperationException(name);
}

record Settings(string Origin, Guid Vault, Guid DeviceA, Guid DeviceB, string TokenA, string TokenB,
    string? FixtureEpochKey = null, string? ClientDirectory = null, Guid RecoveryRecord = default);
record Clear(string Category, string Kind, Guid[] Parents, string? Value);

sealed class Client(Uri endpoint, Guid vault, Guid device, string token, byte[] key, uint slot, JsonSerializerOptions json,
    SyncJournal journal) : IDisposable
{
    private readonly HttpSyncChannel channel = new(new(endpoint, vault, device), 1, "1.2.0", _ => Task.FromResult(token),
        new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false })
            { Timeout = TimeSpan.FromSeconds(5) });
    private readonly FixtureNonceWriter writer = new(slot);
    private SyncExchange? exchange;
    public int Pending => journal.PendingCount;

    public void Dispose() => channel.Dispose();
    public int HeadCount(Guid record) => journal.ReadHeads(record).Count;
    public string? SingleValue(Guid record) => Decode(journal.ReadHeads(record).Single()).Value;

    public void Edit(Guid record, string category, string kind, string? value)
    {
        var parents = journal.ReadHeads(record).Select(head => head.RevisionId).Order().ToArray();
        var revision = Guid.NewGuid();
        var clear = new Clear(category, kind, parents, value);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(clear, json);
        try
        {
            var frame = SyncEnvelope.Encrypt(key, new(vault, record, revision, 1), bytes, writer.Reserve());
            var wire = new Wire(Guid.NewGuid(), record, revision, parents, 1,
                B64([1, .. frame.Nonce, .. frame.Tag, .. frame.Ciphertext]));
            journal.CommitLocal(wire);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private Clear Decode(Wire entry)
    {
        if (entry.KeyEpoch != 1)
            throw new InvalidDataException("Unexpected key epoch.");
        string base64 = entry.Envelope.Replace('-', '+').Replace('_', '/');
        var frame = Convert.FromBase64String(base64.PadRight((base64.Length + 3) / 4 * 4, '='));
        if (frame.Length < 30 || frame[0] != 1) throw new InvalidDataException("Unknown test envelope.");
        var plaintext = SyncEnvelope.Open(key, new(vault, entry.RecordId, entry.RevisionId, entry.KeyEpoch),
            new(frame[1..13], frame[29..], frame[13..29]));
        try
        {
            var clear = JsonSerializer.Deserialize<Clear>(plaintext, json) ?? throw new InvalidDataException();
            if (clear.Parents is null || !clear.Parents.SequenceEqual(entry.ParentRevisions)
                || clear.Category is not ("note" or "password" or "card")
                || clear.Kind is not ("create" or "update" or "resolve" or "delete")
                || (clear.Kind == "delete") != (clear.Value is null)
                || (clear.Kind == "create") != (entry.ParentRevisions.Length == 0)
                || (clear.Kind == "resolve" && entry.ParentRevisions.Length < 2))
                throw new InvalidDataException("Invalid decrypted content.");
            return clear;
        }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    public Task<SyncPushReceipt> SendSaved(PendingSyncBatch batch, CancellationToken ct = default) => channel.SendAsync(batch, ct);

    public async Task<int> Push(bool replayBeforeAccept = false)
    {
        var batch = journal.PreparePush();
        if (batch is null) return 0;
        var receipt = await SendSaved(batch);
        if (replayBeforeAccept) receipt = await SendSaved(batch);
        if (!journal.ConfirmPush(receipt)) throw new InvalidDataException("Receipt no longer matches the durable batch.");
        return batch.Operations.Length;
    }

    public Task<PullPage> ReadPage(CancellationToken ct = default) => channel.ReadAsync(ct);

    public async Task Pull(bool replayBeforeAck = false)
    {
        var page = await ReadPage();
        if (page.SchemaVersion != 1 || page.HasMore || string.IsNullOrEmpty(page.Cursor))
            throw new InvalidDataException("Unexpected test page.");
        var pending = CommitPage(page);
        if (replayBeforeAck)
        {
            var repeated = await ReadPage();
            if (!repeated.Changes.Select(e => e.RevisionId).SequenceEqual(page.Changes.Select(e => e.RevisionId)))
                throw new InvalidDataException("Unacknowledged page changed.");
            foreach (var e in repeated.Changes) Decode(e);
        }
        await SendAcknowledgement(pending);
        if (!journal.FinishAcknowledgement(pending)) throw new InvalidDataException("ACK no longer matches the durable cursor.");
    }

    public PendingSyncAcknowledgement CommitPage(PullPage page) =>
        journal.CommitPull(page, revision => Decode(revision));

    public async Task SendAcknowledgement(PendingSyncAcknowledgement acknowledgement)
    {
        if (await AcknowledgeAsync(acknowledgement, default) != AcknowledgementResult.Committed)
            throw new InvalidDataException("Expected 204.");
    }

    public Task<SyncRound> Exchange() => (exchange ??= new(journal, channel, revision => Decode(revision))).RunAsync();

    public Task<AcknowledgementResult> AcknowledgeAsync(PendingSyncAcknowledgement acknowledgement, CancellationToken ct) =>
        channel.AcknowledgeAsync(acknowledgement, ct);

    public async Task ExpectRevoked()
    {
        try { await channel.ReadAsync(default); }
        catch (HttpRequestException error) when (error.StatusCode == HttpStatusCode.Unauthorized) { return; }
        throw new InvalidDataException("Expected 401 for a revoked credential.");
    }

    private static string B64(byte[] value) => Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
