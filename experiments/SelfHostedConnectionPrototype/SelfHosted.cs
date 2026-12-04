using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography.X509Certificates;
using SecurePassword.Views.Sync;

internal sealed record Target
{
    internal Uri Origin { get; }
    internal Target(string input)
    {
        if (!SyncServerProbe.TryParseOrigin(input, out var origin))
            throw new ArgumentException("Enter a server HTTPS origin without a path, credentials or parameters.");
        Origin = origin;
    }
}

internal sealed record CandidateSession(Guid VaultId, string Bearer);

internal sealed class TargetTransport : IDisposable
{
    private readonly Target target;
    private readonly HttpClient client;
    internal TargetTransport(Target target, X509Certificate2? approvedPrivateRoot = null)
    {
        this.target = target;
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(5)
        };
        // Full chain and hostname checks, with either OS roots or this locally approved root.
        var chain = new X509ChainPolicy { DisableCertificateDownloads = true };
        chain.ApplicationPolicy.Add(new System.Security.Cryptography.Oid("1.3.6.1.5.5.7.3.1"));
        if (approvedPrivateRoot != null)
        {
            chain.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.CustomTrustStore.Add(approvedPrivateRoot);
        }
        // Private roots are managed out of band. Do not fetch network revocation metadata.
        chain.RevocationMode = X509RevocationMode.Offline;
        chain.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        if (approvedPrivateRoot != null) chain.RevocationMode = X509RevocationMode.NoCheck;
        handler.SslOptions.CertificateChainPolicy = chain;
        client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(12) };
    }

    private async Task<bool> IsOkAsync(string path, string? bearer, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(target.Origin, path));
        if (bearer != null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
            request.Headers.Add("X-SecurePassword-Client-Version", "1.2.0");
        }
        using var result = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        return result.StatusCode == HttpStatusCode.OK;
    }

    internal Task<bool> ProbeAsync(CancellationToken ct) => IsOkAsync("/sync/v1/health", null, ct);
    internal Task<ServerProbeResult> CheckServerAsync(CancellationToken ct) =>
        new SyncServerProbe(client).CheckAsync(target.Origin.AbsoluteUri, ct);
    internal Task<bool> VerifyNewSessionAsync(CandidateSession session, CancellationToken ct) =>
        IsOkAsync($"/sync/v1/vaults/{session.VaultId:D}/changes?limit=1", session.Bearer, ct);
    public void Dispose() => client.Dispose();
}

internal sealed class SwitchWizard
{
    private readonly object gate = new();
    private readonly string[] pending;
    private bool switching;
    private Target active;
    internal Target Active { get { lock (gate) return active; } }
    internal IReadOnlyList<string> PendingOperationIds => Array.AsReadOnly(pending);
    // This model never sends queued edits; the real scheduler needs a durable profile fence.
    internal SwitchWizard(Target active, IEnumerable<string> currentPending)
    {
        this.active = active;
        pending = currentPending.ToArray();
    }

    internal async Task<bool> ChangeAsync(Target candidate, bool confirmed, X509Certificate2? privateRoot,
        Func<Target, CancellationToken, Task<CandidateSession?>> reauthorizeCandidate, CancellationToken ct)
    {
        lock (gate)
        {
            if (!confirmed || switching) return false;
            switching = true;
        }

        try
        {
            using var transport = new TargetTransport(candidate, privateRoot);
            if (!await transport.ProbeAsync(ct)) return false;
            ct.ThrowIfCancellationRequested();
            CandidateSession? session = await reauthorizeCandidate(candidate, ct);
            if (session is null || session.VaultId == Guid.Empty || string.IsNullOrEmpty(session.Bearer)
                || !await transport.VerifyNewSessionAsync(session, ct))
                return false;
            lock (gate)
            {
                ct.ThrowIfCancellationRequested();
                active = candidate;
                // Outbox remains untouched. It MUST NOT be sent to candidate without verified
                // vault/device binding and a separately approved migration operation.
                return true;
            }
        }
        catch (HttpRequestException) { return false; }
        finally { lock (gate) switching = false; }
    }
}
