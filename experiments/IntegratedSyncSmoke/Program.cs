using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using SyncPrototype;

var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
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
        using var writerClient = new Client(loopback, settings.Vault, settings.TokenA, fixtureKey, 1, options);
        writerClient.Edit(Guid.NewGuid(), "note", "create", "synthetic-crash-recovery");
        var queued = writerClient.SnapshotPending();
        RecoverySpool.Save(stagePath, queued, options);
        await writerClient.SendSaved(queued);
        Environment.Exit(41);
    }
    finally { CryptographicOperations.ZeroMemory(fixtureKey); }
}
if (args is ["resume-recovery", var resumePath])
{
    // No writer and no vault key in the restarted process: resend exact wire
    // bytes and idempotency key before deleting the durable test file.
    var queued = RecoverySpool.Load(resumePath, options);
    using var replayClient = new Client(loopback, settings.Vault, settings.TokenA, [], 0, options);
    await replayClient.SendSaved(queued);
    File.Delete(resumePath);
    Console.WriteLine("PASS recovery ciphertext replay");
    return;
}
if (args is [var phase, var pagePath] && phase is "stage-receive" or "resume-receive")
{
    var fixtureKey = Convert.FromBase64String(settings.FixtureEpochKey ?? throw new InvalidOperationException("Missing fixture key."));
    try
    {
        using var receiver = new Client(loopback, settings.Vault, settings.TokenB, fixtureKey, 0, options);
        if (phase == "stage-receive")
        {
            var page = await receiver.ReadPage();
            receiver.ApplyRecoveryPage(page);
            RecoverySpool.SavePage(pagePath, page, options);
            Environment.Exit(42); // After local publication, before acknowledgement.
        }
        var durable = RecoverySpool.LoadPage(pagePath, options);
        receiver.ApplyRecoveryPage(durable);
        await receiver.Acknowledge(durable.Cursor);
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
    using var a = new Client(loopback, settings.Vault, settings.TokenA, epochKey, 1, options);
    using var b = new Client(loopback, settings.Vault, settings.TokenB, epochKey, 2, options);
    var record = Guid.NewGuid();
    a.Edit(record, "note", "create", "synthetic-entry-v1");
    var pending = await a.Push(replayBeforeAccept: true);
    await b.Pull();
    Check(pending == 1 && b.SingleValue(record) == "synthetic-entry-v1", "create + replay with unchanged envelope");

    b.Edit(record, "note", "update", "synthetic-entry-v2");
    await b.Push();
    await a.Pull();
    Check(a.SingleValue(record) == "synthetic-entry-v2", "edit from the second client");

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
    await a.Pull();
    Console.WriteLine("PASS 8 fixture checks: two clients, rotation not tested");
}
finally { CryptographicOperations.ZeroMemory(epochKey); }

static void Check(bool condition, string name)
{
    if (!condition) throw new InvalidOperationException(name);
}

record Settings(string Origin, Guid Vault, string TokenA, string TokenB, string? FixtureEpochKey = null);
record Wire(Guid OperationId, Guid RecordId, Guid RevisionId, Guid[] ParentRevisions, uint KeyEpoch, string Envelope);
record Clear(string Category, string Kind, Guid[] Parents, string? Value);
record PullPage(int SchemaVersion, Wire[] Changes, string Cursor, bool HasMore);
record Receipt(Guid BatchId, Guid[] AcceptedOperationIds);

sealed class Client(Uri endpoint, Guid vault, string token, byte[] key, uint slot, JsonSerializerOptions json) : IDisposable
{
    private readonly HttpClient http = new(new HttpClientHandler
    {
        AllowAutoRedirect = false, UseCookies = false, UseProxy = false
    }) { BaseAddress = endpoint, Timeout = TimeSpan.FromSeconds(5) };
    private readonly FixtureNonceWriter writer = new(slot);
    private readonly Dictionary<Guid, (Wire Wire, Clear Clear)> revisions = new();
    private readonly List<Wire> pending = [];
    public int Pending => pending.Count;
    private string PathFor(string suffix) => $"/sync/v1/vaults/{vault:D}/{suffix}";

    public void Dispose() => http.Dispose();
    private IEnumerable<Guid> Heads(Guid record)
    {
        var entries = revisions.Values.Where(pair => pair.Wire.RecordId == record).ToArray();
        return entries.Select(pair => pair.Wire.RevisionId)
            .Except(entries.SelectMany(pair => pair.Wire.ParentRevisions));
    }
    public int HeadCount(Guid record) => Heads(record).Count();
    public string? SingleValue(Guid record) => revisions[Heads(record).Single()].Clear.Value;

    public void Edit(Guid record, string category, string kind, string? value)
    {
        var parents = Heads(record).Order().ToArray();
        var revision = Guid.NewGuid();
        var clear = new Clear(category, kind, parents, value);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(clear, json);
        try
        {
            var frame = SyncEnvelope.Encrypt(key, new(vault, record, revision, 1), bytes, writer);
            var wire = new Wire(Guid.NewGuid(), record, revision, parents, 1,
                B64([1, .. frame.Nonce, .. frame.Tag, .. frame.Ciphertext]));
            Apply(wire);
            pending.Add(wire);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private void Apply(Wire entry)
    {
        if (revisions.TryGetValue(entry.RevisionId, out var current))
        {
            if (current.Wire.OperationId != entry.OperationId || current.Wire.RecordId != entry.RecordId
                || current.Wire.KeyEpoch != entry.KeyEpoch || current.Wire.Envelope != entry.Envelope
                || !current.Wire.ParentRevisions.SequenceEqual(entry.ParentRevisions))
                throw new InvalidDataException("A repeated revision changed.");
            return;
        }
        if (entry.KeyEpoch != 1 || entry.ParentRevisions.Length > 8 ||
            entry.ParentRevisions.Distinct().Count() != entry.ParentRevisions.Length ||
            entry.ParentRevisions.Any(p => !revisions.TryGetValue(p, out var prior) || prior.Wire.RecordId != entry.RecordId))
            throw new InvalidDataException("Unexpected causal state.");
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
            revisions.Add(entry.RevisionId, (entry, clear));
        }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    public QueuedBatch SnapshotPending()
    {
        if (pending.Count == 0) throw new InvalidOperationException("No queued operations.");
        return new(Guid.NewGuid(), JsonSerializer.SerializeToUtf8Bytes(
            new { schemaVersion = 1, changes = pending.ToArray() }, json), pending.Select(x => x.OperationId).ToArray());
    }

    public async Task SendSaved(QueuedBatch batch)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, PathFor("changes"));
        request.Headers.Authorization = new("Bearer", token);
        request.Headers.Add("X-SecurePassword-Client-Version", "1.2.0");
        request.Headers.Add("Idempotency-Key", batch.BatchId.ToString("D"));
        request.Content = new ByteArrayContent(batch.WireBody);
        request.Content.Headers.ContentType = new("application/json");
        using var result = await http.SendAsync(request);
        result.EnsureSuccessStatusCode();
        var receipt = await result.Content.ReadFromJsonAsync<Receipt>(json);
        if (receipt?.BatchId != batch.BatchId || !receipt.AcceptedOperationIds.SequenceEqual(batch.Operations))
            throw new InvalidDataException("Incorrect receipt.");
    }

    public async Task<int> Push(bool replayBeforeAccept = false)
    {
        if (pending.Count == 0) return 0;
        var batch = SnapshotPending();
        await SendSaved(batch);
        if (replayBeforeAccept) await SendSaved(batch);
        pending.Clear();
        return batch.Operations.Length;
    }

    public async Task<PullPage> ReadPage()
    {
        using var r = await Call(HttpMethod.Get, "changes?limit=100");
        r.EnsureSuccessStatusCode();
        return await r.Content.ReadFromJsonAsync<PullPage>(json) ?? throw new InvalidDataException("Missing page.");
    }

    public async Task Pull(bool replayBeforeAck = false)
    {
        var page = await ReadPage();
        if (page.SchemaVersion != 1 || page.HasMore || string.IsNullOrEmpty(page.Cursor))
            throw new InvalidDataException("Unexpected test page.");
        foreach (var e in page.Changes) Apply(e);
        if (replayBeforeAck)
        {
            var repeated = await ReadPage();
            if (!repeated.Changes.Select(e => e.RevisionId).SequenceEqual(page.Changes.Select(e => e.RevisionId)))
                throw new InvalidDataException("Unacknowledged page changed.");
            foreach (var e in repeated.Changes) Apply(e);
        }
        await Acknowledge(page.Cursor);
    }

    public void ApplyRecoveryPage(PullPage page)
    {
        if (page.SchemaVersion != 1 || page.HasMore || page.Changes.Length != 1 ||
            string.IsNullOrEmpty(page.Cursor))
            throw new InvalidDataException("Expected one synthetic recovery event.");
        foreach (var e in page.Changes) Apply(e);
        CheckRecoveredValue(page.Changes[0].RecordId);
    }

    private void CheckRecoveredValue(Guid record)
    {
        if (SingleValue(record) != "synthetic-crash-recovery")
            throw new InvalidDataException("Unexpected recovery value.");
    }

    public async Task Acknowledge(string cursor)
    {
        using var ack = await Call(HttpMethod.Post, "acknowledgements", Guid.NewGuid(), new { cursor });
        if (ack.StatusCode != HttpStatusCode.NoContent) throw new InvalidDataException("Expected 204.");
    }

    public async Task ExpectRevoked()
    {
        using var r = await Call(HttpMethod.Get, "changes");
        if (r.StatusCode != HttpStatusCode.Unauthorized) throw new InvalidDataException("Expected 401 for a revoked credential.");
    }

    private async Task<HttpResponseMessage> Call(HttpMethod method, string target, Guid? id = null, object? body = null)
    {
        using var request = new HttpRequestMessage(method, PathFor(target));
        request.Headers.Authorization = new("Bearer", token);
        request.Headers.Add("X-SecurePassword-Client-Version", "1.2.0");
        if (id is not null) request.Headers.Add("Idempotency-Key", id.Value.ToString("D"));
        if (body is not null) request.Content = JsonContent.Create(body, options: json);
        return await http.SendAsync(request);
    }

    private static string B64(byte[] value) => Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
