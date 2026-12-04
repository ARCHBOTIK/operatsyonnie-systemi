using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecurePassword;

internal sealed record StagedVaultRecord(string Category, int LegacyId, Guid RecordId, JsonElement Data);
internal sealed record StagedVault(int Version, Guid Vault, Guid Source, string SourceDigest, StagedVaultRecord[] Records);

[JsonSerializable(typeof(StagedVault))]
internal sealed partial class StagedVaultJson : JsonSerializerContext { }

/// <summary>Prepares a verified, independently encrypted copy of a closed native vault.</summary>
/// <remarks>The staged copy never becomes an active vault or a sync outbox.</remarks>
internal static class LegacyVaultStage
{
    internal const string Extension = ".spstage";
    private const int MaxKeyBytes = 4096;
    private const int MaxSnapshotBytes = 50 * 1024 * 1024;
    private const int MaxRecords = 12_000;
    private const string StageKey = "staging-key";
    private const string StageData = "staging-data";
    private static readonly string[] Categories = ["passwords", "cards", "notes"];

    internal static StagedVault Prepare(string sourceDirectory, string destination, Guid vault, string password,
        CancellationToken ct = default)
    {
        var (source, target) = Paths(sourceDirectory, destination);
        if (vault == Guid.Empty) throw new ArgumentException("Expected a destination vault identity.", nameof(vault));
        if (File.Exists(target)) throw new IOException("A stage already exists at the requested destination.");
        ct.ThrowIfCancellationRequested();
        var original = ReadSource(source, password, ct);
        var staged = new StagedVault(1, vault, Guid.NewGuid(), original.Digest,
            original.Records.Select(row => new StagedVaultRecord(row.Category, row.Id, Guid.NewGuid(), row.Data)).ToArray());

        var temporary = Path.Combine(Path.GetDirectoryName(target)!, $".{Guid.NewGuid():N}.spstage.tmp");
        bool ownsTemporary = false;
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                ownsTemporary = true;
                WriteArchive(stream, staged, password, ct);
                stream.Flush(flushToDisk: true);
            }
            ct.ThrowIfCancellationRequested();
            var verified = VerifyArchive(temporary, original, password);
            if (Fingerprint(source) != original.Digest)
                throw new InvalidDataException("The source vault changed during preparation.");
            ct.ThrowIfCancellationRequested();
            File.Move(temporary, target, overwrite: false);
            ownsTemporary = false;
            return verified;
        }
        finally
        {
            if (ownsTemporary) File.Delete(temporary);
        }
    }

    internal static StagedVault Verify(string sourceDirectory, string destination, string password, CancellationToken ct = default)
    {
        var (source, target) = Paths(sourceDirectory, destination);
        ct.ThrowIfCancellationRequested();
        return VerifyArchive(target, ReadSource(source, password, ct), password);
    }

    internal static void RollbackPreparation(string sourceDirectory, string destination, string password)
    {
        var (source, target) = Paths(sourceDirectory, destination);
        VerifyArchive(target, ReadSource(source, password, default), password);
        File.Delete(target);
    }

    private static (string Source, string Target) Paths(string sourceDirectory, string destination)
    {
        if (!Path.IsPathFullyQualified(sourceDirectory) || !Path.IsPathFullyQualified(destination))
            throw new ArgumentException("Expect absolute source and stage paths.");
        var source = Path.GetFullPath(sourceDirectory);
        var target = Path.GetFullPath(destination);
        var parent = Path.GetDirectoryName(target)!;
        var relative = Path.GetRelativePath(source, parent);
        if (!string.Equals(Path.GetExtension(target), Extension, StringComparison.OrdinalIgnoreCase) ||
            (relative != ".." && !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal)
                && !Path.IsPathRooted(relative)))
            throw new ArgumentException("The stage must be outside the source vault directory.");
        CheckDirectory(source);
        CheckDirectory(parent);
        return (source, target);
    }

    private static void CheckDirectory(string path)
    {
        for (DirectoryInfo? directory = new(path); directory is not null; directory = directory.Parent)
        {
            if (!directory.Exists || directory.Attributes.HasFlag(FileAttributes.ReparsePoint))
                throw new IOException("Stage and vault paths need local, non-redirected directories.");
        }
    }

    private static byte[] ReadFile(string path, int limit)
    {
        if (File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
            throw new IOException("A vault file is redirected.");
        using var stream = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return ReadBytes(stream, stream.Length, limit);
    }

    private static byte[] ReadBytes(Stream source, long length, int limit)
    {
        if (length <= 0 || length > limit) throw new InvalidDataException("Invalid size in vault snapshot.");
        var bytes = new byte[(int)length];
        source.ReadExactly(bytes);
        if (source.ReadByte() != -1) throw new InvalidDataException("Snapshot size changed.");
        return bytes;
    }

    private static byte[] ReadCategory(string directory, string category, int limit)
    {
        try { return ReadFile(Path.Combine(directory, category + ".dat"), limit); }
        catch (FileNotFoundException) { return []; }
    }

    private sealed record SourceRecord(string Category, int Id, JsonElement Data);
    private sealed record SourceSnapshot(string Digest, SourceRecord[] Records);

    private static SourceSnapshot ReadSource(string source, string password, CancellationToken ct)
    {
        var keyFile = ReadFile(Path.Combine(source, "keys.dat"), MaxKeyBytes);
        byte[] dek = Unlock(keyFile, password);
        try
        {
            using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            digest.AppendData(SHA256.HashData(keyFile));
            var records = new List<SourceRecord>();
            var remaining = MaxSnapshotBytes;
            foreach (var category in Categories)
            {
                ct.ThrowIfCancellationRequested();
                var file = ReadCategory(source, category, remaining);
                remaining -= file.Length;
                digest.AppendData(SHA256.HashData(file));
                if (file.Length == 0) continue;
                if (file.Length <= 28) throw new InvalidDataException("Truncated encrypted category.");
                var clear = EncryptionFunctions.DecryptData(dek, file);
                try
                {
                    using var document = JsonDocument.Parse(clear);
                    if (document.RootElement.ValueKind == JsonValueKind.Null) continue;
                    if (document.RootElement.ValueKind != JsonValueKind.Array)
                        throw new InvalidDataException("Invalid native category.");
                    var ids = new HashSet<int>();
                    foreach (var row in document.RootElement.EnumerateArray())
                    {
                        if (row.ValueKind != JsonValueKind.Object || !row.TryGetProperty("Id", out var id) ||
                            id.ValueKind != JsonValueKind.Number || !id.TryGetInt32(out int value) ||
                            !ids.Add(value) || records.Count >= MaxRecords)
                            throw new InvalidDataException("Invalid or duplicated native record identity.");
                        records.Add(new(category, value, row.Clone()));
                    }
                }
                finally { CryptographicOperations.ZeroMemory(clear); }
            }
            return new(Convert.ToHexString(digest.GetHashAndReset()), records.ToArray());
        }
        finally { CryptographicOperations.ZeroMemory(dek); }
    }

    private static string Fingerprint(string source)
    {
        using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        digest.AppendData(SHA256.HashData(ReadFile(Path.Combine(source, "keys.dat"), MaxKeyBytes)));
        var remaining = MaxSnapshotBytes;
        foreach (var category in Categories)
        {
            var file = ReadCategory(source, category, remaining);
            remaining -= file.Length;
            digest.AppendData(SHA256.HashData(file));
        }
        return Convert.ToHexString(digest.GetHashAndReset());
    }

    private static byte[] Unlock(byte[] keyFile, string password)
    {
        keyManager.ReadKeyFile(keyFile, out var salt, out var wrapped, out var parameters);
        if (salt.Length != 16 || wrapped.Length != 60 || parameters.MemorySize > 262144 ||
            parameters.Iterations > 8 || parameters.ParallelismDegree > 8)
            throw new InvalidDataException("Unsupported approved native key parameters.");
        var kek = EncryptionFunctions.GenerateKEKwArgon2id(password, salt, parameters);
        try { return EncryptionFunctions.DecryptDEK(kek, wrapped); }
        finally { CryptographicOperations.ZeroMemory(kek); }
    }

    private static void WriteArchive(Stream stream, StagedVault value, string password, CancellationToken ct)
    {
        byte[] dek = EncryptionFunctions.GenerateDEK();
        try
        {
            byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(value, StagedVaultJson.Default.StagedVault);
            try
            {
                if (plaintext.Length + 28 > MaxSnapshotBytes)
                    throw new InvalidDataException("The staged vault exceeds the size limit.");
                var key = keyManager.CreatePackedKeyFile(dek, password, EncryptionFunctions.GetArgonParameters(OSType.Android));
                ct.ThrowIfCancellationRequested();
                using var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true);
                using (var output = archive.CreateEntry(StageKey, CompressionLevel.NoCompression).Open()) output.Write(key);
                using (var output = archive.CreateEntry(StageData, CompressionLevel.NoCompression).Open())
                    output.Write(EncryptionFunctions.EncryptData(dek, plaintext));
            }
            finally { CryptographicOperations.ZeroMemory(plaintext); }
        }
        finally { CryptographicOperations.ZeroMemory(dek); }
    }

    private static StagedVault VerifyArchive(string path, SourceSnapshot original, string password)
    {
        if (File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint)) throw new IOException("The stage file is redirected.");
        using var stream = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length > MaxSnapshotBytes + MaxKeyBytes + 1024) throw new InvalidDataException("Invalid stage size.");
        using var archive = new ZipArchive(stream, ZipArchiveMode.Read);
        if (archive.Entries.Count != 2 || archive.GetEntry(StageKey) is not { } key ||
            archive.GetEntry(StageData) is not { } data || data.Length <= 28)
            throw new InvalidDataException("Invalid stage archive.");
        using var keyStream = key.Open();
        using var dataStream = data.Open();
        byte[] dek = Unlock(ReadBytes(keyStream, key.Length, MaxKeyBytes), password);
        try
        {
            var clear = EncryptionFunctions.DecryptData(dek, ReadBytes(dataStream, data.Length, MaxSnapshotBytes));
            try
            {
                var staged = JsonSerializer.Deserialize(clear, StagedVaultJson.Default.StagedVault)
                    ?? throw new InvalidDataException("Missing staged vault.");
                if (staged.Version != 1 || staged.Vault == Guid.Empty || staged.Source == Guid.Empty ||
                    staged.SourceDigest != original.Digest || staged.Records is null || staged.Records.Length != original.Records.Length)
                    throw new InvalidDataException("The stage does not match the source snapshot.");
                var ids = new HashSet<Guid>();
                foreach (var (expected, saved) in original.Records.Zip(staged.Records))
                {
                    if (saved is null || saved.RecordId == Guid.Empty || !ids.Add(saved.RecordId) ||
                        expected.Category != saved.Category || expected.Id != saved.LegacyId ||
                        !JsonElement.DeepEquals(expected.Data, saved.Data))
                        throw new InvalidDataException("A staged record does not match the source snapshot.");
                }
                return staged;
            }
            finally { CryptographicOperations.ZeroMemory(clear); }
        }
        finally { CryptographicOperations.ZeroMemory(dek); }
    }
}
