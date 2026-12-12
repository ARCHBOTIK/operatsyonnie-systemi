using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using SecurePassword.SyncStorage;

namespace SecurePassword.NativeHpkeInterop;

internal static class InteropCheck
{
    internal static byte[] Run(nint library, string vectorJson, byte[]? packetFromPeer)
        => Run(new OpenSslHpke(library), vectorJson, packetFromPeer);

    internal static byte[] Run(IAuthenticatedHpke hpke, string vectorJson, byte[]? packetFromPeer)
    {
        using var document = JsonDocument.Parse(vectorJson);
        var vector = document.RootElement;
        if (vector.GetProperty("mode").GetInt32() != 2 || vector.GetProperty("kem_id").GetInt32() != 32 ||
            vector.GetProperty("kdf_id").GetInt32() != 1 || vector.GetProperty("aead_id").GetInt32() != 2)
            throw new InvalidDataException("Expected the published Auth AES-256-GCM vector.");

        var message = vector.GetProperty("encryptions")[0];
        var ownerPrivate = Hex(vector, "skSm");
        var ownerPublic = Hex(vector, "pkSm");
        var receiverPrivate = Hex(vector, "skRm");
        var receiverPublic = Hex(vector, "pkRm");
        var info = Hex(vector, "info");
        var associated = Hex(message, "aad");
        var expected = Hex(message, "pt");
        byte[] published = [.. Hex(vector, "enc"), .. Hex(message, "ct")];
        try
        {
            Check(hpke.Open(ownerPublic, receiverPrivate, info, associated, published), expected);
            if (packetFromPeer is not null)
                Check(hpke.Open(ownerPublic, receiverPrivate, info, associated, packetFromPeer), expected);
            var sealedPacket = hpke.Seal(ownerPrivate, receiverPublic, info, associated, expected);
            Check(hpke.Open(ownerPublic, receiverPrivate, info, associated, sealedPacket), expected);
            Reject(() => hpke.Open(receiverPublic, receiverPrivate, info, associated, sealedPacket));
            Reject(() => hpke.Open(ownerPublic, ownerPrivate, info, associated, sealedPacket));
            Reject(() => hpke.Seal(ownerPrivate, new byte[32], info, associated, expected));
            var lowOrder=new byte[32];lowOrder[0]=1;
            Reject(() => hpke.Seal(ownerPrivate,lowOrder,info,associated,expected));
            Reject(() => hpke.Open(new byte[32],receiverPrivate,info,associated,sealedPacket));
            var wrongInfo = info.ToArray();
            wrongInfo[0] ^= 1;
            Reject(() => hpke.Open(ownerPublic, receiverPrivate, wrongInfo, associated, sealedPacket));
            var wrongTag = sealedPacket.ToArray();
            wrongTag[^1] ^= 1;
            Reject(() => hpke.Open(ownerPublic, receiverPrivate, info, associated, wrongTag));
            CheckEpochBox(hpke, ownerPrivate, receiverPublic, receiverPrivate, ownerPublic);
            return sealedPacket;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ownerPrivate);
            CryptographicOperations.ZeroMemory(receiverPrivate);
        }
    }

    private static void CheckEpochBox(IAuthenticatedHpke hpke, byte[] ownerPrivate, byte[] receiverPublic,
        byte[] receiverPrivate, byte[] ownerPublic)
    {
        Check(hpke.PublicKey(ownerPrivate), ownerPublic);
        var box = new PairingEpochBox(hpke);
        var scope = new PairingEpochScope("https://localhost:38443", Guid.NewGuid(), Guid.NewGuid(),
            Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32)), DateTimeOffset.UtcNow.AddMinutes(2).ToUnixTimeMilliseconds(),
            Guid.NewGuid(), 2, new string('a', 64));
        var epochKey = RandomNumberGenerator.GetBytes(PairingEpochBox.KeyBytes);
        var receiptSecret = RandomNumberGenerator.GetBytes(PairingEpochBox.KeyBytes);
        try
        {
            var packet = box.Seal(scope, ownerPrivate, receiverPublic, epochKey);
            Check(box.Open(scope, ownerPublic, receiverPrivate, packet), epochKey);
            Reject(() => box.Open(scope with { Epoch = 3 }, ownerPublic, receiverPrivate, packet));
            Reject(() => box.Open(scope with { Fingerprint = new string('b', 64) }, ownerPublic, receiverPrivate, packet));
            var receiptPacket = box.SealWithReceipt(scope, ownerPrivate, receiverPublic, epochKey, receiptSecret);
            var expected = new byte[PairingEpochBox.KeyBytes * 2];
            try
            {
                epochKey.CopyTo(expected, 0);
                receiptSecret.CopyTo(expected, PairingEpochBox.KeyBytes);
                Check(box.OpenWithReceipt(scope, ownerPublic, receiverPrivate, receiptPacket), expected);
                Reject(() => box.OpenWithReceipt(scope with { RequestId = Guid.NewGuid() }, ownerPublic, receiverPrivate, receiptPacket));
                Reject(() => box.Open(scope, ownerPublic, receiverPrivate, receiptPacket));
            }
            finally { CryptographicOperations.ZeroMemory(expected); }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(epochKey);
            CryptographicOperations.ZeroMemory(receiptSecret);
        }
    }

    private static byte[] Hex(JsonElement source, string name) =>
        Convert.FromHexString(source.GetProperty(name).GetString() ?? throw new InvalidDataException("Missing vector field."));

    private static void Check(byte[] actual, byte[] expected)
    {
        try
        {
            if (!actual.AsSpan().SequenceEqual(expected)) throw new InvalidDataException("HPKE plaintext does not match the vector.");
        }
        finally { CryptographicOperations.ZeroMemory(actual); }
    }

    private static void Reject(Func<byte[]> attempt)
    {
        try { CryptographicOperations.ZeroMemory(attempt()); }
        catch (CryptographicException) { return; }
        throw new InvalidDataException("OpenSSL accepted altered test data.");
    }
}
