using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

#if ANDROID
using Android.Content;
using Android.Net.Wifi;
#endif

namespace SecurePassword;

public sealed class NetworkService
{
    public const int SyncPort = 50555;
    private static readonly TimeSpan DefaultConnectTimeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan DefaultHandshakeTimeout = TimeSpan.FromSeconds(30);

    private static readonly TimeSpan DefaultPeerAuthenticationTimeout = TimeSpan.FromSeconds(5);
    private readonly int _port;
    private readonly TimeSpan _peerAuthenticationTimeout;
    private readonly IPAddress? _testAddress;

    public NetworkService() : this(SyncPort, DefaultPeerAuthenticationTimeout, null) { }

    internal NetworkService(int port, TimeSpan peerAuthenticationTimeout, IPAddress? testAddress)
    {
        _port = port;
        _peerAuthenticationTimeout = peerAuthenticationTimeout;
        _testAddress = testAddress;
    }

    public event Action<string>? StatusChanged;

    public string? GetLocalIpAddress() => GetLocalIpAddresses().FirstOrDefault();

    public IReadOnlyList<string> GetLocalIpAddresses()
    {
        var addresses = new List<string>();
#if ANDROID
        // Wi-Fi may have private reachability even when Android's default Internet
        // route is cellular, or the access point has no Internet at all.
        if (GetAndroidWifiIpAddress() is string wifiAddress && QrPairingPayload.IsPrivateIpv4(wifiAddress))
            addresses.Add(wifiAddress);
#endif
        addresses.AddRange(GetLocalIpAddressesFromNetworkInterfaces());
        return addresses.Distinct(StringComparer.Ordinal).ToArray();
    }

    public async Task<byte[]> StartReceiverFlowAsync(PairingSecret pairingSecret, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pairingSecret);
        cancellationToken.ThrowIfCancellationRequested();
        TimeSpan remaining = pairingSecret.ExpiresAt - DateTimeOffset.UtcNow;
        if (remaining <= TimeSpan.Zero)
            throw new InvalidOperationException("Код сопряжения истёк.");

        if (_testAddress is null && GetLocalIpAddress() is null)
            throw new InvalidOperationException("Нет подключения к локальной сети.");

        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        lifetime.CancelAfter(remaining);
        // Keep a private copy for this receive. The QR owner can dispose its
        // PairingSecret on cancellation while a socket is still unwinding.
        byte[] secretBytes = pairingSecret.GetSecretBytes();
        var listener = new TcpListener(_testAddress ?? IPAddress.Any, _port);
        try
        {
            listener.Start(4);
            using var stopRegistration = lifetime.Token.Register(listener.Stop);

            while (true)
            {
                lifetime.Token.ThrowIfCancellationRequested();
                StatusChanged?.Invoke("Ожидание подключения устройства...");
                using TcpClient peer = await listener.AcceptTcpClientAsync(lifetime.Token);
                if (peer.Client.RemoteEndPoint is not IPEndPoint remote ||
                    (_testAddress is null && !QrPairingPayload.IsPrivateIpv4(remote.Address.ToString())))
                    continue;

                StatusChanged?.Invoke("Устройство подключилось. Проверка аутентификации...");
                using var attempt = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
                attempt.CancelAfter(_peerAuthenticationTimeout);
                try
                {
                    byte[] archive = await ReceiveFromPeerAsync(peer, secretBytes, attempt);
                    if (lifetime.IsCancellationRequested)
                    {
                        CryptographicOperations.ZeroMemory(archive);
                        lifetime.Token.ThrowIfCancellationRequested();
                    }
                    return archive;
                }
                catch (Exception exception) when (exception is OperationCanceledException or IOException or
                                                   InvalidDataException or SocketException or CryptographicException)
                {
                    lifetime.Token.ThrowIfCancellationRequested();
                    // A half-open, disconnected or unauthenticated peer must not
                    // consume the QR. Each retry has fresh nonces and no import side effects.
                    StatusChanged?.Invoke("Подключение не завершилось. Повторите отправку с тем же кодом.");
                }
            }
        }
        catch (Exception e) when (lifetime.IsCancellationRequested &&
                                   e is SocketException or ObjectDisposedException or InvalidOperationException)
        {
            throw new OperationCanceledException(lifetime.Token);
        }
        catch (SocketException exception) when (exception.SocketErrorCode == SocketError.AddressAlreadyInUse)
        {
            throw new InvalidOperationException("Порт синхронизации уже занят. Закройте другой приём базы и попробуйте снова.", exception);
        }
        catch (SocketException exception)
        {
            throw new InvalidOperationException("Не удалось открыть TCP-приём.", exception);
        }
        finally
        {
            listener.Stop();
            CryptographicOperations.ZeroMemory(secretBytes);
        }
    }

    private async Task<byte[]> ReceiveFromPeerAsync(TcpClient peer, byte[] secretBytes, CancellationTokenSource attempt)
    {
        CancellationToken token = attempt.Token;
        await using NetworkStream stream = peer.GetStream();

        // Stage 1: Generate SessionId and ReceiverNonce
        byte[] sessionId = new byte[P2PProtocol.SessionIdLength];
        byte[] receiverNonce = new byte[P2PProtocol.NonceLength];
        RandomNumberGenerator.Fill(sessionId);
        RandomNumberGenerator.Fill(receiverNonce);

        // Message 1: Send Init (SessionId, ReceiverNonce)
        await P2PProtocol.WriteMessageAsync(stream, P2PMessageType.Init, sessionId, receiverNonce, token);

        // Message 2: Read AuthRequest (SessionId, SenderNonce (32) || SenderProof (32))
        var (_, recvSessionId2, authReqPayload) = await P2PProtocol.ReadMessageAsync(
            stream, P2PMessageType.AuthRequest, token);

        if (!CryptographicOperations.FixedTimeEquals(sessionId, recvSessionId2))
            throw new InvalidDataException("Session ID mismatch in AuthRequest.");

        if (authReqPayload.Length != P2PProtocol.NonceLength + P2PProtocol.MacLength)
            throw new InvalidDataException("Invalid AuthRequest payload length.");

        byte[] senderNonce = authReqPayload[..P2PProtocol.NonceLength];
        byte[] senderProof = authReqPayload[P2PProtocol.NonceLength..];

        P2PProtocol.DeriveSessionKeys(secretBytes, sessionId, receiverNonce, senderNonce,
            out byte[] authKey, out byte[] transportKey);

        try
        {
            // Verify SenderProof
            byte[] expectedSenderProof = P2PProtocol.ComputeSenderProof(authKey, sessionId, receiverNonce, senderNonce);
            bool senderValid = CryptographicOperations.FixedTimeEquals(expectedSenderProof, senderProof);
            CryptographicOperations.ZeroMemory(expectedSenderProof);

            if (!senderValid)
            {
                throw new CryptographicException("Ошибка взаимной аутентификации: неверный код сопряжения.");
            }

            // Message 3: Send AuthResponse (ReceiverProof)
            byte[] receiverProof = P2PProtocol.ComputeReceiverProof(authKey, sessionId, receiverNonce, senderNonce);
            await P2PProtocol.WriteMessageAsync(stream, P2PMessageType.AuthResponse, sessionId, receiverProof, token);

            attempt.CancelAfter(DefaultHandshakeTimeout);
            StatusChanged?.Invoke("Аутентификация успешна. Приём зашифрованных данных...");

            // Message 4: Read VaultPayload
            var (_, recvSessionId4, encryptedPayload) = await P2PProtocol.ReadMessageAsync(
                stream, P2PMessageType.VaultPayload, token);

            if (!CryptographicOperations.FixedTimeEquals(sessionId, recvSessionId4))
                throw new InvalidDataException("Session ID mismatch in VaultPayload.");

            token.ThrowIfCancellationRequested();

            return P2PProtocol.DecryptPayload(
                encryptedPayload, transportKey, sessionId, receiverNonce, senderNonce);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(authKey);
            CryptographicOperations.ZeroMemory(transportKey);
        }
    }

    public async Task SendVaultFlowAsync(
        string ip,
        string rawPairingCode,
        byte[] vaultArchiveBytes,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(ip))
            throw new ArgumentException("IP-адрес получателя не указан.", nameof(ip));

        string normalizedAddress = ip.Trim();
        if (!IPAddress.TryParse(normalizedAddress, out IPAddress? address) ||
            (!address.Equals(_testAddress) && !QrPairingPayload.IsPrivateIpv4(normalizedAddress)))
            throw new ArgumentException("Требуется private IPv4-адрес получателя.", nameof(ip));

        if (!PairingSecret.TryNormalize(rawPairingCode, out string normalizedCode))
            throw new ArgumentException("Код сопряжения должен содержать 12 допустимых символов.", nameof(rawPairingCode));

        ArgumentNullException.ThrowIfNull(vaultArchiveBytes);

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(DefaultConnectTimeout);

        try
        {
            using var client = new TcpClient();
            StatusChanged?.Invoke($"Подключение к {normalizedAddress}...");
            await client.ConnectAsync(address, _port, timeoutCts.Token);
            timeoutCts.CancelAfter(DefaultHandshakeTimeout);
            StatusChanged?.Invoke("Соединение установлено. Выполнение аутентификации...");

            await using NetworkStream stream = client.GetStream();

            // Message 1: Read Init (SessionId, ReceiverNonce)
            var (msgType1, sessionId, receiverNonce) = await P2PProtocol.ReadMessageAsync(
                stream, P2PMessageType.Init, timeoutCts.Token);

            if (receiverNonce.Length != P2PProtocol.NonceLength)
                throw new InvalidDataException("Invalid ReceiverNonce length.");

            // Generate SenderNonce
            byte[] senderNonce = new byte[P2PProtocol.NonceLength];
            RandomNumberGenerator.Fill(senderNonce);

            // Derive Keys
            byte[] secretBytes = Encoding.UTF8.GetBytes(normalizedCode);
            byte[] authKey;
            byte[] transportKey;
            try
            {
                P2PProtocol.DeriveSessionKeys(secretBytes, sessionId, receiverNonce, senderNonce, out authKey, out transportKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secretBytes);
            }

            try
            {
                // Compute SenderProof
                byte[] senderProof = P2PProtocol.ComputeSenderProof(authKey, sessionId, receiverNonce, senderNonce);
                byte[] authReqPayload = new byte[P2PProtocol.NonceLength + P2PProtocol.MacLength];
                Buffer.BlockCopy(senderNonce, 0, authReqPayload, 0, P2PProtocol.NonceLength);
                Buffer.BlockCopy(senderProof, 0, authReqPayload, P2PProtocol.NonceLength, P2PProtocol.MacLength);

                // Message 2: Send AuthRequest
                await P2PProtocol.WriteMessageAsync(stream, P2PMessageType.AuthRequest, sessionId, authReqPayload, timeoutCts.Token);

                // Message 3: Read AuthResponse (ReceiverProof)
                var (msgType3, recvSessionId3, receiverProof) = await P2PProtocol.ReadMessageAsync(
                    stream, P2PMessageType.AuthResponse, timeoutCts.Token);

                if (!CryptographicOperations.FixedTimeEquals(sessionId, recvSessionId3))
                    throw new InvalidDataException("Session ID mismatch in AuthResponse.");

                // Verify ReceiverProof
                byte[] expectedReceiverProof = P2PProtocol.ComputeReceiverProof(authKey, sessionId, receiverNonce, senderNonce);
                bool receiverValid = CryptographicOperations.FixedTimeEquals(expectedReceiverProof, receiverProof);
                CryptographicOperations.ZeroMemory(expectedReceiverProof);

                if (!receiverValid)
                {
                    throw new CryptographicException("Ошибка аутентификации принимающей стороны: код сопряжения неверен.");
                }

                StatusChanged?.Invoke("Аутентификация успешна. Шифрование и отправка базы...");

                // Message 4: Encrypt and Send VaultPayload
                byte[] encryptedPayload = P2PProtocol.EncryptPayload(
                    vaultArchiveBytes, transportKey, sessionId, receiverNonce, senderNonce);

                await P2PProtocol.WriteMessageAsync(stream, P2PMessageType.VaultPayload, sessionId, encryptedPayload, timeoutCts.Token);
                StatusChanged?.Invoke("База данных успешно передана.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(authKey);
                CryptographicOperations.ZeroMemory(transportKey);
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("Превышено время ожидания ответа от второго устройства.");
        }
        catch (SocketException exception)
        {
            throw new InvalidOperationException($"Не удалось подключиться к {normalizedAddress}:{_port}. Проверьте адрес и сеть.", exception);
        }
        catch (IOException exception)
        {
            throw new InvalidOperationException("Соединение было разорвано во время отправки данных.", exception);
        }
    }

    private static IEnumerable<string> GetLocalIpAddressesFromNetworkInterfaces()
    {
        return NetworkInterface.GetAllNetworkInterfaces()
            .Where(IsUsableLanInterface)
            .SelectMany(networkInterface => GetPrivateLanAddresses(networkInterface)
                .Select(address => new
                {
                    Address = address,
                    Interface = networkInterface
                }))
            .OrderByDescending(candidate => candidate.Interface.NetworkInterfaceType == NetworkInterfaceType.Wireless80211)
            .ThenByDescending(candidate => candidate.Interface.NetworkInterfaceType == NetworkInterfaceType.Ethernet)
            .Select(candidate => candidate.Address.ToString());
    }

    private static bool IsUsableLanInterface(NetworkInterface networkInterface)
    {
        if (networkInterface.OperationalStatus != OperationalStatus.Up)
            return false;

        if (networkInterface.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
            return false;

        string name = networkInterface.Name.ToLowerInvariant();
#if ANDROID
        // Android cellular interfaces often have RFC1918 addresses too.
        if (name.StartsWith("rmnet", StringComparison.Ordinal) ||
            name.StartsWith("ccmni", StringComparison.Ordinal) ||
            name.StartsWith("pdp", StringComparison.Ordinal) ||
            name.StartsWith("wwan", StringComparison.Ordinal))
            return false;
#endif
        string description = networkInterface.Description.ToLowerInvariant();

        return !VirtualInterfaceNameParts.Any(part => name.Contains(part) || description.Contains(part)) &&
            !VirtualInterfaceNamePrefixes.Any(part => name.StartsWith(part, StringComparison.Ordinal));
    }

    private static IEnumerable<IPAddress> GetPrivateLanAddresses(NetworkInterface networkInterface)
    {
        return networkInterface.GetIPProperties()
            .UnicastAddresses
            .Select(information => information.Address)
            .Where(address => address.AddressFamily == AddressFamily.InterNetwork)
            .Where(IsPrivateIpv4Address);
    }

    private static bool IsPrivateIpv4Address(IPAddress address)
    {
        byte[] bytes = address.GetAddressBytes();
        return bytes[0] == 10 ||
               (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) ||
               (bytes[0] == 192 && bytes[1] == 168);
    }

#if ANDROID
    private static string? GetAndroidWifiIpAddress()
    {
        try
        {
            var wifiManager = Android.App.Application.Context.GetSystemService(Context.WifiService) as WifiManager;
            int ipAddress = wifiManager?.ConnectionInfo?.IpAddress ?? 0;
            if (ipAddress == 0)
                return null;

            byte[] bytes = BitConverter.GetBytes(ipAddress);
            return new IPAddress(bytes).ToString();
        }
        catch
        {
            return null;
        }
    }
#endif

    private static readonly string[] VirtualInterfaceNamePrefixes = ["tun", "utun", "tap", "ppp", "veth", "tailscale", "wireguard"];

    private static readonly string[] VirtualInterfaceNameParts =
    [
        "vpn", "wintun", "loopback", "hyper-v", "docker", "virtualbox", "vmware"
    ];
}
