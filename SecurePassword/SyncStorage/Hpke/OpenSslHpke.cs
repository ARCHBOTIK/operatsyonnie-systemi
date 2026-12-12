using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace SecurePassword.SyncStorage;

// Shared single-shot RFC 9180 Auth, X25519/HKDF-SHA256/AES-256-GCM binding.
// The caller owns the library handle for the entire use of this binding.
internal sealed unsafe class OpenSslHpke(nint library, nint libraryContext = 0) : IAuthenticatedHpke
{
    private const int AuthMode = 2;
    private const int Sender = 0;
    private const int Receiver = 1;
    private const int KeyBytes = 32;
    private const int TagBytes = 16;
    private const int MaximumClearBytes = 64;
    private const int MaximumContextBytes = 1024;

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct Suite(ushort kem, ushort kdf, ushort aead)
    {
        private readonly ushort kemId = kem;
        private readonly ushort kdfId = kdf;
        private readonly ushort aeadId = aead;
    }

    private static readonly Suite Algorithm = new(0x20, 1, 2);

    private readonly delegate* unmanaged[Cdecl]<int, Suite, int, nint, byte*, nint> newContext =
        (delegate* unmanaged[Cdecl]<int, Suite, int, nint, byte*, nint>)Export(library, "OSSL_HPKE_CTX_new");
    private readonly delegate* unmanaged[Cdecl]<nint, void> freeContext =
        (delegate* unmanaged[Cdecl]<nint, void>)Export(library, "OSSL_HPKE_CTX_free");
    private readonly delegate* unmanaged[Cdecl]<nint, byte*, byte*, byte*, nuint, nint> newKey =
        (delegate* unmanaged[Cdecl]<nint, byte*, byte*, byte*, nuint, nint>)Export(library, "EVP_PKEY_new_raw_private_key_ex");
    private readonly delegate* unmanaged[Cdecl]<nint, void> freeKey =
        (delegate* unmanaged[Cdecl]<nint, void>)Export(library, "EVP_PKEY_free");
    private readonly delegate* unmanaged[Cdecl]<nint, byte*, nuint*, int> getRawPublicKey =
        (delegate* unmanaged[Cdecl]<nint, byte*, nuint*, int>)Export(library, "EVP_PKEY_get_raw_public_key");
    private readonly delegate* unmanaged[Cdecl]<nint, nint, int> setAuthPrivate =
        (delegate* unmanaged[Cdecl]<nint, nint, int>)Export(library, "OSSL_HPKE_CTX_set1_authpriv");
    private readonly delegate* unmanaged[Cdecl]<nint, byte*, nuint, int> setAuthPublic =
        (delegate* unmanaged[Cdecl]<nint, byte*, nuint, int>)Export(library, "OSSL_HPKE_CTX_set1_authpub");
    private readonly delegate* unmanaged[Cdecl]<nint, byte*, nuint*, byte*, nuint, byte*, nuint, int> encapsulate =
        (delegate* unmanaged[Cdecl]<nint, byte*, nuint*, byte*, nuint, byte*, nuint, int>)Export(library, "OSSL_HPKE_encap");
    private readonly delegate* unmanaged[Cdecl]<nint, byte*, nuint, nint, byte*, nuint, int> decapsulate =
        (delegate* unmanaged[Cdecl]<nint, byte*, nuint, nint, byte*, nuint, int>)Export(library, "OSSL_HPKE_decap");
    private readonly delegate* unmanaged[Cdecl]<nint, byte*, nuint*, byte*, nuint, byte*, nuint, int> seal =
        (delegate* unmanaged[Cdecl]<nint, byte*, nuint*, byte*, nuint, byte*, nuint, int>)Export(library, "OSSL_HPKE_seal");
    private readonly delegate* unmanaged[Cdecl]<nint, byte*, nuint*, byte*, nuint, byte*, nuint, int> open =
        (delegate* unmanaged[Cdecl]<nint, byte*, nuint*, byte*, nuint, byte*, nuint, int>)Export(library, "OSSL_HPKE_open");

    private static nint Export(nint library, string symbol) => NativeLibrary.GetExport(library, symbol);

    public byte[] GeneratePrivateKey() => RandomNumberGenerator.GetBytes(KeyBytes);

    public byte[] PublicKey(ReadOnlySpan<byte> privateKey)
    {
        if (privateKey.Length != KeyBytes) throw new ArgumentException("Expected 32 X25519 private-key bytes.");
        var key = ImportPrivate(privateKey);
        try
        {
            var result = new byte[KeyBytes];
            nuint length = KeyBytes;
            fixed (byte* bytes = result)
                Require(getRawPublicKey(key, bytes, &length) == 1 && length == KeyBytes);
            return result;
        }
        finally { freeKey(key); }
    }

    public byte[] Seal(ReadOnlySpan<byte> ownerKey, ReadOnlySpan<byte> receiverKey, ReadOnlySpan<byte> info,
        ReadOnlySpan<byte> associated, ReadOnlySpan<byte> clear)
    {
        Validate(ownerKey, receiverKey, info, associated, clear.Length);
        var packet = new byte[KeyBytes + clear.Length + TagBytes];
        var context = newContext(AuthMode, Algorithm, Sender, libraryContext, null);
        nint owner = 0;
        Require(context != 0);
        try
        {
            owner = ImportPrivate(ownerKey);
            nuint encLength = KeyBytes, ctLength = (nuint)(clear.Length + TagBytes);
            fixed (byte* buffer = packet, receiver = receiverKey, scope = info, aad = associated, plaintext = clear)
            {
                Require(setAuthPrivate(context, owner) == 1);
                Require(encapsulate(context, buffer, &encLength, receiver, KeyBytes, scope, (nuint)info.Length) == 1);
                Require(encLength == KeyBytes);
                Require(seal(context, buffer + KeyBytes, &ctLength, aad, (nuint)associated.Length, plaintext, (nuint)clear.Length) == 1);
                Require(ctLength == (nuint)(clear.Length + TagBytes));
            }
            return packet;
        }
        finally
        {
            freeContext(context);
            freeKey(owner);
        }
    }

    public byte[] Open(ReadOnlySpan<byte> ownerKey, ReadOnlySpan<byte> receiverKey, ReadOnlySpan<byte> info,
        ReadOnlySpan<byte> associated, ReadOnlySpan<byte> packet)
    {
        int length = packet.Length - KeyBytes - TagBytes;
        Validate(ownerKey, receiverKey, info, associated, length);
        var plaintext = new byte[length];
        var context = newContext(AuthMode, Algorithm, Receiver, libraryContext, null);
        nint receiver = 0;
        Require(context != 0);
        try
        {
            receiver = ImportPrivate(receiverKey);
            nuint clearLength = (nuint)length;
            fixed (byte* buffer = packet, owner = ownerKey, scope = info, aad = associated, output = plaintext)
            {
                Require(setAuthPublic(context, owner, KeyBytes) == 1);
                Require(decapsulate(context, buffer, KeyBytes, receiver, scope, (nuint)info.Length) == 1);
                Require(open(context, output, &clearLength, aad, (nuint)associated.Length,
                    buffer + KeyBytes, (nuint)(length + TagBytes)) == 1);
                Require(clearLength == (nuint)length);
            }
            return plaintext;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
        finally
        {
            freeContext(context);
            freeKey(receiver);
        }
    }

    private nint ImportPrivate(ReadOnlySpan<byte> key)
    {
        fixed (byte* algorithm = "X25519\0"u8, raw = key)
        {
            var value = newKey(libraryContext, algorithm, null, raw, KeyBytes);
            Require(value != 0);
            return value;
        }
    }

    private static void Validate(ReadOnlySpan<byte> owner, ReadOnlySpan<byte> receiver, ReadOnlySpan<byte> info,
        ReadOnlySpan<byte> associated, int clearLength)
    {
        if (owner.Length != KeyBytes || receiver.Length != KeyBytes || clearLength is < 1 or > MaximumClearBytes ||
            info.Length is < 1 or > MaximumContextBytes || associated.Length is < 1 or > MaximumContextBytes)
            throw new ArgumentException("Invalid HPKE input.");
    }

    private static void Require(bool ok)
    {
        if (!ok) throw new CryptographicException("OpenSSL HPKE rejected the operation.");
    }
}
