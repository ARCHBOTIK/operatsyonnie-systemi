using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using SecurePassword;

await RoundTripAfterDisconnect();
await RoundTripAfterIdlePeerAndWrongPairing();
await OversizeControlFrameDoesNotWaitForBody();
await CancelledReceiverReleasesListener();
await PairingExpiryReleasesListener();
QrAddressValidation();
Console.WriteLine("PASS 6 LAN transport scenarios");

static NetworkService NewService(out int port, int timeoutMilliseconds = 500)
{
    var probe = new TcpListener(IPAddress.Loopback, 0);
    probe.Start();
    port = ((IPEndPoint)probe.LocalEndpoint).Port;
    probe.Stop();
    return new NetworkService(port, TimeSpan.FromMilliseconds(timeoutMilliseconds), IPAddress.Loopback);
}

static async Task RoundTripAfterDisconnect()
{
    var service = NewService(out int port);
    using var secret = PairingSecret.Generate(8);
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    var receiver = service.StartReceiverFlowAsync(secret, deadline.Token);
    using (var probe = new TcpClient())
    {
        await probe.ConnectAsync(IPAddress.Loopback, port, deadline.Token);
        var init = await P2PProtocol.ReadMessageAsync(probe.GetStream(), P2PMessageType.Init, deadline.Token);
        Check(init.Payload.Length == P2PProtocol.NonceLength, "first peer should receive the SPP1 header");
    }

    await SendAndCheck(service, secret, receiver, deadline.Token);
}

static async Task RoundTripAfterIdlePeerAndWrongPairing()
{
    var service = NewService(out int port);
    using var secret = PairingSecret.Generate(8);
    string wrong = (secret.RawCode[0] == 'A' ? "B" : "A") + secret.RawCode[1..];
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    var receiver = service.StartReceiverFlowAsync(secret, deadline.Token);
    using var idle = new TcpClient();
    await idle.ConnectAsync(IPAddress.Loopback, port, deadline.Token);
    await P2PProtocol.ReadMessageAsync(idle.GetStream(), P2PMessageType.Init, deadline.Token);
    await Throws<InvalidOperationException>(async () =>
        await service.SendVaultFlowAsync("127.0.0.1", wrong, [1, 2, 3], deadline.Token));
    await SendAndCheck(service, secret, receiver, deadline.Token);
}

static async Task OversizeControlFrameDoesNotWaitForBody()
{
    var service = NewService(out int port, timeoutMilliseconds: 10_000);
    using var secret = PairingSecret.Generate(8);
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    var receiver = service.StartReceiverFlowAsync(secret, deadline.Token);
    using var externalListener = new TcpClient();
    await externalListener.ConnectAsync(IPAddress.Loopback, port, deadline.Token);
    NetworkStream stream = externalListener.GetStream();
    var init = await P2PProtocol.ReadMessageAsync(stream, P2PMessageType.Init, deadline.Token);
    byte[] header = new byte[26];
    P2PProtocol.Magic.CopyTo(header, 0);
    header[4] = P2PProtocol.Version;
    header[5] = (byte)P2PMessageType.AuthRequest;
    init.SessionId.CopyTo(header, 6);
    BinaryPrimitives.WriteInt32BigEndian(header.AsSpan(22), P2PProtocol.MaxPacketSize);
    await stream.WriteAsync(header, deadline.Token);
    Check(await stream.ReadAsync(new byte[1], deadline.Token) == 0, "oversize control frame must be rejected");
    await SendAndCheck(service, secret, receiver, deadline.Token);
}

static async Task CancelledReceiverReleasesListener()
{
    var service = NewService(out int port);
    using var secret = PairingSecret.Generate(8);
    using var cancelled = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    var receiver = service.StartReceiverFlowAsync(secret, cancelled.Token);
    using var probe = new TcpClient();
    await probe.ConnectAsync(IPAddress.Loopback, port, cancelled.Token);
    await P2PProtocol.ReadMessageAsync(probe.GetStream(), P2PMessageType.Init, cancelled.Token);

    cancelled.Cancel();
    secret.Dispose();

    // Create a new QR immediately; we must not have to wait for the old peer to disconnect.
    using var fresh = PairingSecret.Generate(8);
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    var replacement = service.StartReceiverFlowAsync(fresh, deadline.Token);
    await Throws<OperationCanceledException>(async () => await receiver);
    await SendAndCheck(service, fresh, replacement, deadline.Token);
}

static async Task PairingExpiryReleasesListener()
{
    var service = NewService(out _);
    using var expiring = PairingSecret.Generate(1);
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    await Throws<OperationCanceledException>(async () => await service.StartReceiverFlowAsync(expiring, deadline.Token));
    Check(!deadline.IsCancellationRequested, "QR must expire before application cancellation");
    using var fresh = PairingSecret.Generate(8);
    using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    await SendAndCheck(service, fresh, service.StartReceiverFlowAsync(fresh, cancellation.Token), cancellation.Token);
}

static void QrAddressValidation()
{
    using var secret = PairingSecret.Generate();
    string qr = QrPairingPayload.Create("192.168.10.24", secret).Serialize();
    Check(QrPairingPayload.TryParse(qr, out var payload, out _) &&
          payload?.Host == "192.168.10.24" && payload.PairingCode == secret.FormattedCode, "canonical LAN QR failed");
    Check(!QrPairingPayload.TryParse(qr.Replace("192.168.10.24", "192.168.10.030"), out _, out _),
        "noncanonical IPv4 must be rejected");
    Check(!QrPairingPayload.TryParse(qr.Replace("192.168.10.24", "127.0.0.1"), out _, out _),
        "loopback IPv4 must be rejected");
}

static async Task SendAndCheck(NetworkService service, PairingSecret secret, Task<byte[]> receiver, CancellationToken token)
{
    byte[] content = [1, 2, 3, 5, 8, 13];
    await service.SendVaultFlowAsync("127.0.0.1", secret.FormattedCode, content, token);
    Check((await receiver).SequenceEqual(content), "SPP1 did not round-trip the original payload");
    Console.WriteLine("PASS SPP1 authenticated round trip");
}

static async Task Throws<T>(Func<Task> operation) where T : Exception
{
    try { await operation(); }
    catch (T) { return; }
    throw new Exception($"Expected {typeof(T).Name}");
}

static void Check(bool condition, string message)
{
    if (!condition)
        throw new Exception(message);
}
