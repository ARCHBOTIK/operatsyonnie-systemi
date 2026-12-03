using System.Buffers.Binary;
using System.Security.Cryptography;

namespace SyncPrototype;

internal readonly record struct Context(Guid Vault, Guid Record, Guid Revision, uint Epoch, byte Version = 1);
internal readonly record struct Sealed(byte[] Nonce, byte[] Ciphertext, byte[] Tag);

// A process-local fixture, never a production allocator. Only one instance may
// use the same writer slot with the same key. The integration must persist reservations.
internal sealed class FixtureNonceWriter(uint slot, uint previous = 0)
{
    private uint next = previous;
    private readonly object gate = new();

    internal byte[] Reserve()
    {
        lock (gate)
        {
            if (slot == 0 || next == uint.MaxValue)
                throw new InvalidOperationException("Nonce allocation is not available.");
            var nonce = new byte[12];
            BinaryPrimitives.WriteUInt32BigEndian(nonce, slot);
            BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4), ++next);
            return nonce;
        }
    }
}

internal static class SyncEnvelope
{
    internal const int KeyBytes = 32, NonceBytes = 12, TagBytes = 16;
    internal const int MaxPlaintext = 262144 - NonceBytes - TagBytes - 1;

    private static byte[] Encode(Context context)
    {
        if (context.Version != 1 || context.Epoch == 0 || context.Vault == Guid.Empty
            || context.Record == Guid.Empty || context.Revision == Guid.Empty)
            throw new ArgumentException("Unsupported or incomplete context.");
        var data = new byte[8 + 1 + 4 + 16 * 3];
        "SPRECORD"u8.CopyTo(data);
        data[8] = context.Version;
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(9), context.Epoch);
        context.Vault.TryWriteBytes(data.AsSpan(13), bigEndian: true, out _);
        context.Record.TryWriteBytes(data.AsSpan(29), bigEndian: true, out _);
        context.Revision.TryWriteBytes(data.AsSpan(45), bigEndian: true, out _);
        return data;
    }

    internal static Sealed Encrypt(ReadOnlySpan<byte> epochKey, Context context,
        ReadOnlySpan<byte> plaintext, FixtureNonceWriter writer)
    {
        if (epochKey.Length != KeyBytes || plaintext.Length is < 1 or > MaxPlaintext)
            throw new ArgumentException("Invalid key size or size of payload.");
        byte[] aad = Encode(context);
        var nonce = writer.Reserve();
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagBytes];
        using var aead = new AesGcm(epochKey, TagBytes);
        aead.Encrypt(nonce, plaintext, ciphertext, tag, aad);
        return new(nonce, ciphertext, tag);
    }

    internal static byte[] Open(ReadOnlySpan<byte> epochKey, Context context, Sealed value)
    {
        if (epochKey.Length != KeyBytes || value.Nonce.Length != NonceBytes
            || value.Tag.Length != TagBytes || value.Ciphertext.Length is < 1 or > MaxPlaintext)
            throw new ArgumentException("Malformed envelope.");
        byte[] aad = Encode(context);
        var plaintext = new byte[value.Ciphertext.Length];
        try
        {
            using var aead = new AesGcm(epochKey, TagBytes);
            aead.Decrypt(value.Nonce, value.Ciphertext, value.Tag, plaintext, aad);
            return plaintext;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
    }
}
