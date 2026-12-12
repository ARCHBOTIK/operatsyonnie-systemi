namespace SecurePassword.SyncStorage;

// RFC 9180 Auth with the fixed agreed 0x20/1/2 suite. No caller-selected suites,
// PSKs, nonce overrides, or sequence manipulation.
public interface IAuthenticatedHpke
{
    byte[] GeneratePrivateKey();
    byte[] PublicKey(ReadOnlySpan<byte> privateKey);
    byte[] Seal(ReadOnlySpan<byte> senderPrivate, ReadOnlySpan<byte> recipientPublic,
        ReadOnlySpan<byte> info, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext);
    byte[] Open(ReadOnlySpan<byte> trustedSenderPublic, ReadOnlySpan<byte> recipientPrivate,
        ReadOnlySpan<byte> info, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> packet);
}
