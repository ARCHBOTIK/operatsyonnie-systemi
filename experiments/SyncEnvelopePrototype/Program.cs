using System.Collections.Concurrent;
using System.Security.Cryptography;
using SecurePassword;
using SyncPrototype;

static void Require(bool expected)
{
    if (!expected) throw new Exception("Fixture assertion failed.");
}
static void Reject<T>(Action action) where T : Exception
{
    try { action(); }
    catch (T) { return; }
    throw new Exception("Fixture operation was not rejected.");
}
static byte[] Changed(byte[] a)
{
    byte[] b = a.ToArray();
    b[0] ^= 1;
    return b;
}
static void Check(string name, Action test)
{
    test();
    Console.WriteLine($"PASS {name}");
}

var context = new Context(Guid.Parse("10000000-0000-4000-8000-000000000001"),
    Guid.Parse("10000000-0000-4000-8000-000000000002"),
    Guid.Parse("10000000-0000-4000-8000-000000000003"), 1);
var key = Enumerable.Range(0, 32).Select(x => (byte)x).ToArray();
var input = "public fixture only"u8.ToArray();
var box = SyncEnvelope.Encrypt(key, context, input, new FixtureNonceWriter(1).Reserve());

Check("local round trip", () => Require(SyncEnvelope.Open(key, context, box).SequenceEqual(input)));
// Fixed, public known-answer vector cross-checked with Python cryptography AESGCM.
Check("cross-library ciphertext and tag vector", () =>
    Require(Convert.ToHexString(box.Ciphertext.Concat(box.Tag).ToArray()).Equals(
        "DB62A6A2A7BDC3BD834F6BC899A618A81F21859A2AFC3CCDCC8F684E4759FC65CCDFF6")));

Check("wrong key rejected", () => Reject<CryptographicException>(() => SyncEnvelope.Open(Changed(key), context, box)));
Check("altered tag, nonce or ciphertext rejected", () =>
{
    foreach (var bad in new[] { box with { Tag = Changed(box.Tag) },
                               box with { Nonce = Changed(box.Nonce) },
                               box with { Ciphertext = Changed(box.Ciphertext) } })
        Reject<CryptographicException>(() => SyncEnvelope.Open(key, context, bad));
});
Check("vault, record, revision and epoch mismatch rejected", () =>
{
    foreach (Context wrong in new[] { context with { Vault = Guid.NewGuid() }, context with { Record = Guid.NewGuid() },
                                      context with { Revision = Guid.NewGuid() }, context with { Epoch = 2 } })
        Reject<CryptographicException>(() => SyncEnvelope.Open(key, wrong, box));
});
Check("unknown version and malformed envelope rejected", () =>
{
    Reject<ArgumentException>(() => SyncEnvelope.Open(key, context with { Version = 2 }, box));
    Reject<ArgumentException>(() => SyncEnvelope.Open(key, context, box with { Tag = new byte[8] }));
    Reject<ArgumentException>(() => SyncEnvelope.Encrypt(key, context, new byte[SyncEnvelope.MaxPlaintext + 1],
        new FixtureNonceWriter(3).Reserve()));
});
Check("parallel unique allocations across two assigned writer slots", () =>
{
    var a = new FixtureNonceWriter(21);
    var b = new FixtureNonceWriter(22);
    ConcurrentDictionary<string, byte> all = new();
    Parallel.For(0, 20000, i => Require(all.TryAdd(Convert.ToHexString((i % 2 == 0 ? a : b).Reserve()), 0)));
    Require(all.Count == 20000);
});
Check("counter boundary and guarded continuation", () =>
{
    var last = new FixtureNonceWriter(4, uint.MaxValue - 1);
    Require(Convert.ToHexString(last.Reserve()) == "0000000400000000FFFFFFFF");
    Reject<InvalidOperationException>(() => last.Reserve());
    Reject<InvalidOperationException>(() => new FixtureNonceWriter(0).Reserve());
    Require(!new FixtureNonceWriter(4, 42).Reserve().SequenceEqual(new FixtureNonceWriter(4, 43).Reserve()));
});
Check("existing Argon2id wrapping rejects a different local master password", () =>
{
    var configuration = EncryptionFunctions.GetArgonParameters(OSType.Android);
    var salt = new byte[16]; // synthetic test only
    byte[] kek = EncryptionFunctions.GenerateKEKwArgon2id("public-fixture-a", salt, configuration);
    byte[] incorrect = EncryptionFunctions.GenerateKEKwArgon2id("public-fixture-b", salt, configuration);
    try
    {
        var wrapped = EncryptionFunctions.EncryptDEKwithGCM(key, kek, out _, out _);
        byte[] recovered = EncryptionFunctions.DecryptDEK(kek, wrapped);
        try { Require(recovered.SequenceEqual(key)); }
        finally { CryptographicOperations.ZeroMemory(recovered); }
        Reject<CryptographicException>(() => EncryptionFunctions.DecryptDEK(incorrect, wrapped));
    }
    finally
    {
        CryptographicOperations.ZeroMemory(kek);
        CryptographicOperations.ZeroMemory(incorrect);
    }
});
