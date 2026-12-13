using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using SecurePassword.Views.Sync;

var old = new Target("https://old.example");
var wizard = new SwitchWizard(old, new[] {"p-1","p-2"});
foreach (var input in new[] {"http://example.test","https://example.test/?x=1","https://example.test/#",
    "https://example.test/other/..","https://x@example.test","https://example.test/a"," https://example.test"})
{
    try { _ = new Target(input); }
    catch (ArgumentException) { continue; }
    throw new Exception("URL accepted");
}
Check(true,"invalid endpoint input");

using var rootKey = ECDsa.Create();
var ca = new CertificateRequest("CN=Fixture",rootKey,HashAlgorithmName.SHA256);
ca.CertificateExtensions.Add(new X509BasicConstraintsExtension(true,false,0,true));
ca.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign,true));
using var root = ca.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1),DateTimeOffset.UtcNow.AddDays(1));
using var leafKey = LoopbackServerCertificate.CreateLeafKey();
using var leaf = MakeLeaf(leafKey,root, IPAddress.Loopback);
using var wrongName = MakeLeaf(leafKey,root, IPAddress.Parse("127.0.0.2"));
using var selfSigned = LoopbackServerCertificate.Prepare(new CertificateRequest("CN=127.0.0.1",leafKey,HashAlgorithmName.SHA256)
    .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1),DateTimeOffset.UtcNow.AddDays(1)));

using var valid = new Fixture(leaf);
using var untrusted = new Fixture(selfSigned);
using var wrongHost = new Fixture(wrongName);
using var redirect = new Fixture(leaf, healthStatus: 302);
using var denied = new Fixture(leaf, authStatus: 401);
int approvals = 0;
async Task<CandidateSession?> Approve(Target target, CancellationToken ct)
{
    await Task.Yield();
    approvals++;
    return Fixture.Session;
}
Check(!await wizard.ChangeAsync(valid.Endpoint,false,root,Approve,default) && valid.Requests == 0,
    "explicit confirmation before network");
Check(!await wizard.ChangeAsync(untrusted.Endpoint,true,null,Approve,default) && approvals == 0,
    "reject untrusted self-signed TLS before authorization");
Check(!await wizard.ChangeAsync(wrongHost.Endpoint,true,root,Approve,default) && approvals == 0,
    "reject wrong certificate identity under trusted root");
Check(!await wizard.ChangeAsync(redirect.Endpoint,true,root,Approve,default) && approvals == 0
    && redirect.Requests == 1, "no redirect and no credentials before TLS health");
Check(!await wizard.ChangeAsync(denied.Endpoint,true,root,Approve,default) && wizard.Active == old,
    "failed candidate authorization preserves original endpoint");

var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
using var stop = new CancellationTokenSource();
var first = wizard.ChangeAsync(valid.Endpoint, true, root, async (_,_) =>
{
    started.SetResult(); await release.Task; return Fixture.Session;
},stop.Token);
await started.Task.WaitAsync(TimeSpan.FromSeconds(12));
Check(!await wizard.ChangeAsync(valid.Endpoint,true,root,Approve,default), "single flight switch");
stop.Cancel();
release.SetResult();
try { await first; throw new Exception("cancel ignored"); } catch (OperationCanceledException) { }
Check(wizard.Active == old, "cancelled change leaves existing selection");

Check(await wizard.ChangeAsync(valid.Endpoint,true,root,Approve,default) && wizard.Active == valid.Endpoint,
    "same-origin fresh authorization activates candidate");
Check(valid.Requests == 3 && valid.Authenticated == 1, "no credential sent in health or after cancelled authorizer");
Check(wizard.PendingOperationIds.SequenceEqual(new[]{"p-1","p-2"}), "pending local work survives every switch");

using var ready = new Fixture(leaf);
using var readyTransport = new TargetTransport(ready.Endpoint, root);
Check(await readyTransport.CheckServerAsync(default) == new ServerProbeResult(ServerProbeStatus.Ready, new(1, 2, 0))
    && ready.Requests == 2 && ready.Authenticated == 0, "client diagnostics verifies readiness and capabilities without credentials");

var untrustedResult = await SyncServerProbe.Default.CheckAsync(untrusted.Endpoint.Origin.AbsoluteUri, default);
Check(untrustedResult.Status == ServerProbeStatus.TlsRejected && untrusted.Requests == 0,
    "ordinary client diagnostics rejects an untrusted TLS certificate");

using var readinessRedirect = new Fixture(leaf, readinessStatus: 302);
using var redirectTransport = new TargetTransport(readinessRedirect.Endpoint, root);
Check((await redirectTransport.CheckServerAsync(default)).Status == ServerProbeStatus.Unavailable
    && readinessRedirect.Requests == 1, "readiness redirects are not followed");

using var badVersion = new Fixture(leaf, minimumVersion: "1.2");
using var badVersionTransport = new TargetTransport(badVersion.Endpoint, root);
Check((await badVersionTransport.CheckServerAsync(default)).Status == ServerProbeStatus.UnsupportedProtocol,
    "diagnostics rejects a malformed minimum client version");

using var oversized = new Fixture(leaf, minimumVersion: new string('1', 4096));
using var oversizedTransport = new TargetTransport(oversized.Endpoint, root);
Check((await oversizedTransport.CheckServerAsync(default)).Status == ServerProbeStatus.UnsupportedProtocol,
    "diagnostics rejects an oversized capabilities response");

static X509Certificate2 MakeLeaf(ECDsa key, X509Certificate2 ca, IPAddress ip)
{
    var req = new CertificateRequest("CN=Fixture leaf",key,HashAlgorithmName.SHA256);
    var names = new SubjectAlternativeNameBuilder(); names.AddIpAddress(ip);
    req.CertificateExtensions.Add(names.Build());
    req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false,false,0,true));
    req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") },true));
    using var copy = req.Create(ca,DateTimeOffset.UtcNow.AddHours(-1),DateTimeOffset.UtcNow.AddHours(1),RandomNumberGenerator.GetBytes(16));
    return LoopbackServerCertificate.Prepare(copy.CopyWithPrivateKey(key));
}
static void Check(bool ok,string name)
{
    if (!ok) throw new Exception(name);
    Console.WriteLine("PASS "+name);
}

sealed class Fixture : IDisposable
{
    private readonly TcpListener listener = new(IPAddress.Loopback,0);
    private readonly CancellationTokenSource shutdown = new();
    private readonly Task worker;
    internal Target Endpoint { get; }
    internal int Requests;
    internal int Authenticated;
    internal static readonly CandidateSession Session = new(Guid.Parse("00000000-0000-4000-8000-000000000001"),"new-fixture-token");

    internal Fixture(X509Certificate2 cert, int healthStatus=200, int authStatus=200,
        int readinessStatus=200, string minimumVersion="1.2.0")
    {
        listener.Start();
        Endpoint = new Target("https://127.0.0.1:" + ((IPEndPoint)listener.LocalEndpoint).Port);
        worker = Task.Run(async () =>
        {
            while (!shutdown.IsCancellationRequested)
            {
                try
                {
                    using var socket = await listener.AcceptTcpClientAsync(shutdown.Token);
                    using var tls = new SslStream(socket.GetStream());
                    await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = cert }, shutdown.Token);
                    using var reader = new StreamReader(tls, Encoding.ASCII, leaveOpen:true);
                    var request = await reader.ReadLineAsync(shutdown.Token);
                    if (request == null) continue;
                    bool token = false, clientVersion = false;
                    while (await reader.ReadLineAsync(shutdown.Token) is { Length: > 0 } line)
                    {
                        if (line == "Authorization: Bearer new-fixture-token") token = true;
                        if (line == "X-SecurePassword-Client-Version: 1.2.0") clientVersion = true;
                    }
                    Interlocked.Increment(ref Requests);
                    if (token) Interlocked.Increment(ref Authenticated);
                    int status = request switch
                    {
                        "GET /sync/v1/health HTTP/1.1" when !token => healthStatus,
                        "GET /sync/v1/readiness HTTP/1.1" when !token => readinessStatus,
                        "GET /sync/v1/capabilities HTTP/1.1" when !token => 200,
                        "GET /sync/v1/vaults/00000000-0000-4000-8000-000000000001/changes?limit=1 HTTP/1.1" when token && clientVersion => authStatus,
                        _ => 400
                    };
                    var body = request switch
                    {
                        "GET /sync/v1/readiness HTTP/1.1" when status == 200 => JsonSerializer.SerializeToUtf8Bytes(new { ok = true }),
                        "GET /sync/v1/capabilities HTTP/1.1" when status == 200 =>
                            JsonSerializer.SerializeToUtf8Bytes(new { protocolVersion = 1, schemaVersion = 1, minimumClientVersion = minimumVersion }),
                        _ => Array.Empty<byte>(),
                    };
                    await tls.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {status} Fixture\r\n" +
                        (status == 302 ? "Location: /follow\r\n" : "") +
                        $"Content-Type: application/json\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n"),shutdown.Token);
                    await tls.WriteAsync(body,shutdown.Token);
                }
                catch (Exception e) when (e is IOException or System.Security.Authentication.AuthenticationException) { }
                catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { break; }
            }
        });
    }

    public void Dispose()
    {
        shutdown.Cancel();
        worker.GetAwaiter().GetResult();
        listener.Stop();
        shutdown.Dispose();
    }
}
