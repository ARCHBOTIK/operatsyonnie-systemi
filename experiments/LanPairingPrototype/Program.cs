using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

foreach (string address in new[]{"https://10.2.3.4:8443","https://172.31.0.8/","https://192.168.10.2"})
    Check(LanPairing.ParseManualAddress(address).Scheme=="https","manual private IPv4 address accepted");

foreach (string address in new[]{"http://10.2.3.4","https://evil.local","https://8.8.8.8","https://10.2.3.4@192.168.0.5",
    "https://192.168.1.2/redirect","https://192.168.010.001","https://[::1]","https://127.0.0.1"})
    Reject(()=>LanPairing.ParseManualAddress(address));

using var rootKey = ECDsa.Create();
var rootRequest = new CertificateRequest("CN=Local fixture root",rootKey,HashAlgorithmName.SHA256);
rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true,false,0,true));
rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign,true));
using var root = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1),DateTimeOffset.UtcNow.AddDays(1));
using var leafKey = LoopbackServerCertificate.CreateLeafKey();
using var otherKey = LoopbackServerCertificate.CreateLeafKey();
using var leaf = Certificate(leafKey,root);
using var other = Certificate(otherKey,root);
byte[] pin = LanPairing.Fingerprint(leaf);
await LanOnlyChecks.Run(root, pin);
string encoded = Convert.ToHexString(pin);
Reject(()=>LanPairing.ParseApprovedInvitation("https://192.168.0.9",encoded,false));
Reject(()=>LanPairing.ParseApprovedInvitation("https://192.168.0.9","not-a-pin",true));
var approved = LanPairing.ParseApprovedInvitation("https://192.168.0.9",encoded,true);
Check(approved.Pin.SequenceEqual(pin),"approved invite preserves exact fingerprint");
Check(await Handshake(root,leaf,pin,"127.0.0.1"),"trusted certificate and confirmed key connect");
Check(!await Handshake(root,other,pin,"127.0.0.1"),"substitute key signed by the same root is rejected");
Check(!await Handshake(root,leaf,pin,"unrelated.home.arpa"),"confirmed key does not bypass hostname validation");
Check(!await Handshake(other,leaf,pin,"127.0.0.1"),"matching pin does not bypass untrusted chain");

static X509Certificate2 Certificate(ECDsa key,X509Certificate2 root)
{
    var req = new CertificateRequest("CN=LAN fixture",key,HashAlgorithmName.SHA256);
    var san = new SubjectAlternativeNameBuilder();
    san.AddIpAddress(IPAddress.Loopback);
    req.CertificateExtensions.Add(san.Build());
    req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false,false,0,true));
    req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature,true));
    req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") },true));
    using var signed = req.Create(root,DateTimeOffset.UtcNow.AddHours(-1),DateTimeOffset.UtcNow.AddHours(1),RandomNumberGenerator.GetBytes(16));
    return LoopbackServerCertificate.Prepare(signed.CopyWithPrivateKey(key));
}

static async Task<bool> Handshake(X509Certificate2 root,X509Certificate2 leaf,byte[] approvedPin,string expectedHost)
{
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
    using var listener = new TcpListener(IPAddress.Loopback,0);
    listener.Start();
    var serve = Task.Run(async () =>
    {
        using var remote = await listener.AcceptTcpClientAsync(deadline.Token);
        using var ssl = new SslStream(remote.GetStream());
        try { await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate=leaf },deadline.Token); }
        catch (AuthenticationException) { }
        catch (IOException) { }
    });
    try
    {
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback,port,deadline.Token);
        using var ssl = new SslStream(client.GetStream());
        try
        {
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost=expectedHost,
                CertificateChainPolicy=LanPairing.TrustLocalRoot(root),
                RemoteCertificateValidationCallback=(_, cert, _, errors)=>
                    LanPairing.MatchesApprovedIdentity(cert,errors,approvedPin)
            },deadline.Token);
            return true;
        }
        catch (AuthenticationException) { return false; }
    }
    finally { await serve; }
}

static void Check(bool ok,string label)
{
    if(!ok) throw new InvalidOperationException(label);
    Console.WriteLine("PASS "+label);
}
static void Reject(Action action)
{
    try { action(); throw new InvalidOperationException("request should be rejected"); }
    catch (ArgumentException) { }
}
