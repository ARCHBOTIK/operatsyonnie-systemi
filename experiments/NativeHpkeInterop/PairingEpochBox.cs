using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace SecurePassword.NativeHpkeInterop;

internal sealed record PairingEpochScope(string Origin, Guid Vault, Guid RequestId, string Challenge,
    long ExpiresAt, Guid OwnerDevice, uint Epoch, string Fingerprint);

// Test-only, single-shot delivery for a vault with uniform visibility. No bearer
// credential, entitlement or persistence decision is carried by this box.
internal sealed class PairingEpochBox(OpenSslHpke hpke)
{
    internal const int KeyBytes = 32;
    internal const int PacketBytes = 80;
    internal const int ReceiptPacketBytes = 112;

    internal byte[] Seal(PairingEpochScope scope, ReadOnlySpan<byte> ownerPrivate,
        ReadOnlySpan<byte> recipientPublic, ReadOnlySpan<byte> epochKey)
    {
        if (epochKey.Length != KeyBytes) throw new ArgumentException("Expected a 32-byte epoch key.");
        return hpke.Seal(ownerPrivate, recipientPublic, Context(scope, "1"), "SecurePassword epoch key"u8, epochKey);
    }

    internal byte[] Open(PairingEpochScope scope, ReadOnlySpan<byte> trustedOwnerPublic,
        ReadOnlySpan<byte> recipientPrivate, ReadOnlySpan<byte> packet)
    {
        if (packet.Length != PacketBytes) throw new CryptographicException("Invalid epoch box length.");
        return hpke.Open(trustedOwnerPublic, recipientPrivate, Context(scope, "1"), "SecurePassword epoch key"u8, packet);
    }

    internal byte[] SealWithReceipt(PairingEpochScope scope, ReadOnlySpan<byte> ownerPrivate,
        ReadOnlySpan<byte> recipientPublic, ReadOnlySpan<byte> epochKey, ReadOnlySpan<byte> receiptSecret)
    {
        if (epochKey.Length != KeyBytes || receiptSecret.Length != KeyBytes)
            throw new ArgumentException("Expected a 32-byte epoch key and a 32-byte receipt secret.");
        Span<byte> plaintext = stackalloc byte[KeyBytes * 2];
        epochKey.CopyTo(plaintext);
        receiptSecret.CopyTo(plaintext[KeyBytes..]);
        try
        {
            return hpke.Seal(ownerPrivate, recipientPublic, Context(scope, "2"),
                "SecurePassword epoch key and receipt"u8, plaintext);
        }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    internal byte[] OpenWithReceipt(PairingEpochScope scope, ReadOnlySpan<byte> trustedOwnerPublic,
        ReadOnlySpan<byte> recipientPrivate, ReadOnlySpan<byte> packet)
    {
        if (packet.Length != ReceiptPacketBytes) throw new CryptographicException("Invalid epoch receipt box length.");
        return hpke.Open(trustedOwnerPublic, recipientPrivate, Context(scope, "2"),
            "SecurePassword epoch key and receipt"u8, packet);
    }

    private static byte[] Context(PairingEpochScope value, string format)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        if (!IsCanonicalOrigin(value.Origin) || value.Vault == Guid.Empty || value.RequestId == Guid.Empty ||
            value.OwnerDevice == Guid.Empty || value.Epoch is 0 or > int.MaxValue ||
            value.ExpiresAt <= now || value.ExpiresAt - now > 7 * 60_000 ||
            !IsChallenge(value.Challenge) || value.Fingerprint is not { Length: 64 } ||
            value.Fingerprint.Any(c => c is not (>= '0' and <= '9' or >= 'a' and <= 'f')))
            throw new InvalidDataException("Invalid pairing epoch scope.");

        var numbers = CultureInfo.InvariantCulture;
        return Encoding.ASCII.GetBytes(string.Join('\n', "SecurePassword pairing epoch offer", format, "2",
            "uniform-vault", value.Origin, value.Vault.ToString("D"), value.RequestId.ToString("D"), value.Challenge,
            value.ExpiresAt.ToString(numbers), value.OwnerDevice.ToString("D"), value.Epoch.ToString(numbers),
            value.Fingerprint));
    }

    private static bool IsCanonicalOrigin(string origin) => origin is { Length: <= 255 } &&
        origin.All(c => c is >= '!' and <= '~') && Uri.TryCreate(origin, UriKind.Absolute, out var uri) &&
        uri.Scheme == Uri.UriSchemeHttps && uri.UserInfo.Length == 0 &&
        string.Equals(origin, uri.GetLeftPart(UriPartial.Authority), StringComparison.Ordinal);

    private static bool IsChallenge(string challenge) => challenge is { Length: 43 } &&
        Base64Url.IsValid(challenge, out int decoded) && decoded == 32 &&
        string.Equals(challenge, Base64Url.EncodeToString(Base64Url.DecodeFromChars(challenge)), StringComparison.Ordinal);
}
