using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecurePassword.SyncStorage;

namespace SecurePassword.Views.Sync;

internal sealed record ProtectedNonceWriter(string AuthorityId, Guid Vault, Guid Device, uint Epoch,
    string KeyId, uint Budget, Guid RequestId, uint? Writer = null, bool Failed = false);
internal sealed record RegisterNonceWriter(Guid Vault, uint Epoch, string KeyId, uint Budget, Guid RequestId);
internal sealed record RegisteredNonceWriter(string AuthorityId, Guid Vault, uint Epoch, string KeyId, uint Budget, uint Writer);
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)]
[JsonSerializable(typeof(ProtectedNonceWriter))]
[JsonSerializable(typeof(RegisterNonceWriter))]
[JsonSerializable(typeof(RegisteredNonceWriter))]
internal sealed partial class WriterJson : JsonSerializerContext { }

// Epoch owner is the only source of the actual commitment. No API accepts a
// caller-selected keyId. Storage delegates must be platform-protected storage.
internal sealed class NonceWriterSession(HttpClient http, string clientVersion, string privateDirectory,
    Func<Task<string?>> read, Func<string, Task> save)
{
    private static readonly SemaphoreSlim gate = new(1, 1);
    private NonceWriterBinding? binding;
    private string? database;
    private SyncBootstrapProfile? profile;
    private ActiveSyncEpoch? epoch;
    private Func<CancellationToken, Task<string?>>? credential;
    private ProtectedNonceWriter? protectedState;

    internal async Task OpenAsync(SyncBootstrapProfile p, Guid device, ActiveSyncEpoch key,
        Func<CancellationToken, Task<string?>> token, CancellationToken ct)
    {
        p.Validate(); key.RequireCurrent();
        if (device == Guid.Empty || p.Epoch != key.Epoch || !Path.IsPathFullyQualified(privateDirectory)) throw new ArgumentException();
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            binding = null; database = null;
            var stored = await read().ConfigureAwait(false); key.RequireCurrent(); ct.ThrowIfCancellationRequested();
            var state = stored is null ? new ProtectedNonceWriter(p.AuthorityId, p.Vault, device, p.Epoch, key.KeyCommitment,
                p.KeyBudget, Guid.NewGuid()) : JsonSerializer.Deserialize(stored, WriterJson.Default.ProtectedNonceWriter) ?? throw new InvalidDataException();
            if (state.AuthorityId != p.AuthorityId || state.Vault != p.Vault || state.Device != device || state.Epoch != key.Epoch ||
                state.KeyId != key.KeyCommitment || state.Budget != p.KeyBudget || state.RequestId == Guid.Empty || state.Failed) throw new InvalidDataException("Writer state changed or requires a fresh epoch.");
            await save(JsonSerializer.Serialize(state, WriterJson.Default.ProtectedNonceWriter)).ConfigureAwait(false);
            key.RequireCurrent(); ct.ThrowIfCancellationRequested();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct); timeout.CancelAfter(TimeSpan.FromSeconds(12));
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(new Uri(p.NonceOrigin), "/writers/register"))
            {
                Content = JsonContent.Create(new RegisterNonceWriter(p.Vault, p.Epoch, key.KeyCommitment, p.KeyBudget, state.RequestId),
                    WriterJson.Default.RegisterNonceWriter),
            };
            var bearer = await token(timeout.Token).ConfigureAwait(false) ?? throw new InvalidDataException("Writer credential unavailable.");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
            request.Headers.Add("X-SecurePassword-Client-Version", clientVersion);
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
            key.RequireCurrent();
            if (response.StatusCode != HttpStatusCode.OK) throw new NonceReservationUnavailableException();
            using var json = await SyncServerProbe.ReadBoundedJsonAsync(response, timeout.Token).ConfigureAwait(false);
            var result = json?.RootElement.Deserialize(WriterJson.Default.RegisteredNonceWriter) ?? throw new InvalidDataException();
            if (result.AuthorityId != p.AuthorityId || result.Vault != p.Vault || result.Epoch != key.Epoch || result.KeyId != key.KeyCommitment ||
                result.Budget != p.KeyBudget || result.Writer is 0 or > 256 || (state.Writer is not null && state.Writer != result.Writer))
                throw new NonceReservationUnavailableException();
            state = state with { Writer = result.Writer };
            key.RequireCurrent(); ct.ThrowIfCancellationRequested();
            await save(JsonSerializer.Serialize(state, WriterJson.Default.ProtectedNonceWriter)).ConfigureAwait(false);
            key.RequireCurrent(); ct.ThrowIfCancellationRequested();
            var verified = new NonceWriterBinding(p.Vault, p.Epoch, key.KeyCommitment, result.Writer, p.KeyBudget);
            var path = Path.Combine(privateDirectory, $"nonce-{p.Vault:N}-{device:N}-{p.Epoch}-{key.KeyCommitment}-{result.Writer}.sqlite");
            await Task.Run(() =>
            {
                key.RequireCurrent(); ct.ThrowIfCancellationRequested();
                Directory.CreateDirectory(privateDirectory);
                if (File.GetAttributes(privateDirectory).HasFlag(FileAttributes.ReparsePoint)) throw new InvalidDataException("Redirected ledger directory refused.");
                if (File.Exists(path) && File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint)) throw new InvalidDataException("Redirected ledger refused.");
                NonceReservationLedger.Provision(path, verified);
            }, ct).ConfigureAwait(false);
            key.RequireCurrent(); ct.ThrowIfCancellationRequested();
            profile = p; epoch = key; credential = token; database = path; binding = verified;
            protectedState=state;
        }
        finally { gate.Release(); }
    }

    internal async Task<byte[]> ReserveAsync(CancellationToken ct)
    {
        var p = profile ?? throw new NonceReservationUnavailableException();
        var key = epoch ?? throw new NonceReservationUnavailableException();
        var writer = binding ?? throw new NonceReservationUnavailableException();
        var path = database ?? throw new NonceReservationUnavailableException();
        try { return await Task.Run(() =>
        {
            key.RequireCurrent(); ct.ThrowIfCancellationRequested();
            using var anchor = new HttpNonceReservationAnchor(new Uri(p.NonceOrigin), p.AuthorityId, clientVersion, credential!, http, ct);
            var nonce = new NonceReservationLedger(path, writer, anchor).Reserve();
            key.RequireCurrent(); ct.ThrowIfCancellationRequested();
            return nonce;
        }, ct).ConfigureAwait(false); }
        catch
        {
            // Never reopen an uncertain writer or keep its epoch available to a
            // caller. Persist the failure across process restarts where possible.
            key.Dispose(); binding=null;
            if(protectedState is {} state)
                try {await save(JsonSerializer.Serialize(state with {Failed=true},WriterJson.Default.ProtectedNonceWriter)).ConfigureAwait(false);} catch { }
            ct.ThrowIfCancellationRequested();
            throw new NonceReservationUnavailableException();
        }
    }
}
