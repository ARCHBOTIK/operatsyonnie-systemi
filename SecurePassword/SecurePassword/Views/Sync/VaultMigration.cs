using System.Security.Cryptography;
using System.Text.Json;
using SecurePassword.SyncStorage;

namespace SecurePassword.Views.Sync;

// Each client stages only its own encrypted files. No shared key, login,
// reservation, cursor or journal is part of this local undo operation.
internal sealed partial class VaultProjection
{
    internal TResult Exclusive<TResult>(Func<TResult> action)
    {
        lock (passwords.ProjectionGate)
        lock (cards.ProjectionGate)
        lock (notes.ProjectionGate)
            return action();
    }

    internal string[] LocalPaths => [passwords.StoragePath, cards.StoragePath, notes.StoragePath];

    internal void ReopenLocal()
    {
        passwords.ReopenMigration();
        cards.ReopenMigration();
        notes.ReopenMigration();
    }

    internal List<IHasID> Inventory() =>
        [.. passwords.MigrationRows(), .. cards.MigrationRows(), .. notes.MigrationRows()];
}

internal sealed record MigrationPreview(int Legacy, int Dirty, int Deleted, string Fingerprint);

// Called on a worker. The protected manifest is the only permission to resume
// an interrupted replacement. A directory or an encrypted file alone is not.
internal sealed class VaultMigration(VaultProjection vault, keyManager keys, string directory,
    Func<string?> read, Action<string> write, Action guard)
{
    private readonly string[] paths = vault.LocalPaths;
    private string KeyFile => keys.WrapperPath;

    private static byte[]? Read(string path)
    {
        try { return FileWorker.readFile(path); }
        catch (FileNotFoundException) { return null; }
    }

    private static string Digest(byte[]? bytes) =>
        bytes is null ? "-" : Convert.ToHexString(SHA256.HashData(bytes));

    private string Fingerprint() => string.Join(".", paths.Append(KeyFile).Select(path => Digest(Read(path))));

    internal MigrationPreview Inspect() => vault.Exclusive(() =>
    {
        guard();
        keys.VerifyLoadedWrapper(Read(KeyFile) ?? throw new InvalidDataException());
        var rows = vault.Inventory();
        if (rows.GroupBy(x => (VaultProjection.Category(x), x.Id)).Any(g => g.Count() != 1))
            throw new InvalidDataException();
        if (rows.Any(x => x.Sync is { } stamp &&
                (stamp.Record == Guid.Empty || stamp.Revision == Guid.Empty || stamp.Parent == Guid.Empty)) ||
            rows.Where(x => x.Sync is not null).GroupBy(x => x.Sync!.Revision).Any(group => group.Count() > 1))
            throw new InvalidDataException();
        foreach (var row in rows.Where(x => x.Sync is null))
        {
            guard();
            row.Sync = new(Guid.NewGuid(), Guid.NewGuid(), null, false, true);
            if (VaultSync.ExceedsLimit(row)) throw new InvalidDataException();
            row.Sync = null;
        }
        var result = new MigrationPreview(rows.Count(x => x.Sync is null),
            rows.Count(x => x.Sync?.Dirty == true), rows.Count(x => x.Sync?.Deleted == true), Fingerprint());
        vault.Inventory();
        guard();
        return result;
    });

    private static readonly JsonSerializerOptions Strict = new()
    {
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false
    };

    private byte[] Stamp<T>(byte[] encrypted) where T : class, IHasID
    {
        var clear = EncryptionFunctions.DecryptData(keys.GetDEK(), encrypted);
        try
        {
            // Do not silently drop fields written by a different client schema.
            var rows = JsonSerializer.Deserialize<List<T>>(clear, Strict) ?? throw new InvalidDataException();
            bool changed = false;
            foreach (var row in rows.Where(row => row.Sync is null))
            {
                guard();
                row.Sync = new(Guid.NewGuid(), Guid.NewGuid(), null, false, true);
                changed = true;
            }
            if (!changed) return encrypted;
            var bytes = JsonSerializer.SerializeToUtf8Bytes(rows);
            try { return EncryptionFunctions.EncryptData(keys.GetDEK(), bytes); }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    private void Publish(string? expected, string next)
    {
        guard();
        if (read() != expected) throw new JournalRecoveryException();
        write(next);
        if (read() != next) throw new JournalRecoveryException();
        guard();
    }

    internal void Prepare(string binding, string fingerprint)
    {
        vault.Exclusive(() =>
        {
            var prior = read();
            if (prior is not (null or "idle")) throw new JournalRecoveryException();
            var check = Inspect();
            if (check.Fingerprint != fingerprint || check.Legacy + check.Dirty != vault.Inventory().Count)
                throw new JournalRecoveryException();
            var id = Guid.NewGuid().ToString("N");
            var folder = Path.Combine(directory, "migration-" + id);
            Directory.CreateDirectory(folder);
            var target = new List<string>();
            for (int i = 0; i < paths.Length; i++)
            {
                guard();
                var source = Read(paths[i]);
                if (source is null) { target.Add("-"); continue; }
                Save(folder, "original" + i, source);
                Verify(FileWorker.readFile(Path.Combine(folder, "original" + i)), i);
                var staged = i switch
                {
                    0 => Stamp<PasswordEntry>(source),
                    1 => Stamp<CardEntry>(source),
                    _ => Stamp<NoteEntry>(source)
                };
                Save(folder, "next" + i, staged);
                Verify(FileWorker.readFile(Path.Combine(folder, "next" + i)), i);
                target.Add(Digest(staged));
            }
            // Only the existing password-wrapped key file is backed up.
            var wrapped = Read(KeyFile) ?? throw new InvalidDataException();
            keys.VerifyLoadedWrapper(wrapped);
            Save(folder, "keys.dat", wrapped);
            target.Add(Digest(wrapped));
            vault.Inventory();
            if (Fingerprint() != fingerprint) throw new JournalRecoveryException();
            Publish(prior, $"ready:{binding}:{id}:{fingerprint}:{string.Join(".", target)}");
            return true;
        });
    }

    private static void Save(string folder, string name, byte[] bytes)
    {
        var path = Path.Combine(folder, name);
        FileWorker.WriteFileAtomically(bytes, path);
        if (!FileWorker.readFile(path).AsSpan().SequenceEqual(bytes)) throw new IOException();
    }

    internal void Replace(string binding, bool rollback)
    {
        try
        {
            vault.Exclusive(() =>
            {
                guard();
                var raw = read() ?? throw new JournalRecoveryException();
                var fields = raw.Split(':');
                if (fields.Length != 5 || (fields[0] != "ready" && !(rollback && fields[0] == "installed")) ||
                    fields[1] != binding ||
                    !Guid.TryParseExact(fields[2], "N", out var id)) throw new JournalRecoveryException();
                var folder = Path.Combine(directory, $"migration-{id:N}");
                var before = fields[3].Split('.');
                var after = fields[4].Split('.');
                if (before.Length != 4 || after.Length != 4 ||
                    Digest(Read(KeyFile)) != before[3] || Digest(Read(Path.Combine(folder, "keys.dat"))) != before[3])
                    throw new JournalRecoveryException();
                keys.VerifyLoadedWrapper(Read(KeyFile) ?? throw new InvalidDataException());
                vault.Inventory();
                var current = Fingerprint().Split('.');
                var replacements = new byte[]?[3];
                for (int i = 0; i < paths.Length; i++)
                {
                    guard();
                    if (current[i] != before[i] && current[i] != after[i]) throw new JournalRecoveryException();
                    var original = Read(Path.Combine(folder, "original" + i));
                    var staged = Read(Path.Combine(folder, "next" + i));
                    if (Digest(original) != before[i] || Digest(staged) != after[i]) throw new JournalRecoveryException();
                    if (original is not null) Verify(original, i);
                    if (staged is not null) Verify(staged, i);
                    replacements[i] = rollback ? original : staged;
                }
                for (int i = 0; i < paths.Length; i++)
                {
                    if (current[i] == Digest(replacements[i])) continue;
                    guard();
                    using var file = FileWorker.PrepareWrite(replacements[i] ?? throw new InvalidDataException(), paths[i]);
                    guard();
                    if (read() != raw || Digest(File.ReadAllBytes(paths[i])) != current[i])
                        throw new JournalRecoveryException();
                    file.Commit();
                }
                vault.ReopenLocal();
                if (Fingerprint() != fields[rollback ? 3 : 4] ||
                    !rollback && vault.Inventory().Any(x => x.Sync is null))
                    throw new JournalRecoveryException();
                Publish(raw, rollback ? "idle" : "installed:" + raw[6..]);
                return true;
            });
        }
        catch
        {
            // A prior category may have committed. Discard its stale cache.
            try { vault.Exclusive(() => { vault.ReopenLocal(); return true; }); }
            catch (Exception) { System.Diagnostics.Trace.TraceError("Vault reopen requires a new authenticated session."); }
            throw;
        }
    }

    internal void SealInstallation(string binding)
    {
        vault.Exclusive(() =>
        {
            CheckInstalled(binding);
            var installed = read() ?? throw new JournalRecoveryException();
            if (!installed.StartsWith($"installed:{binding}:", StringComparison.Ordinal))
                throw new JournalRecoveryException();
            Publish(installed, "sealed:" + installed["installed:".Length..]);
            return true;
        });
    }

    internal void CheckInstalled(string binding)
    {
        vault.Exclusive(() =>
        {
            guard();
            var fields = read()?.Split(':');
            if (fields is not ["installed" or "sealed", var saved, _, _, var target] ||
                saved != binding || target != Fingerprint() || vault.Inventory().Any(x => x.Sync is null))
                throw new JournalRecoveryException();
            return true;
        });
    }

    private void Verify(byte[] encrypted, int index)
    {
        var clear = EncryptionFunctions.DecryptData(keys.GetDEK(), encrypted);
        try
        {
            _ = index switch
            {
                0 => JsonSerializer.Deserialize<List<PasswordEntry>>(clear)?.Count,
                1 => JsonSerializer.Deserialize<List<CardEntry>>(clear)?.Count,
                _ => JsonSerializer.Deserialize<List<NoteEntry>>(clear)?.Count
            } ?? throw new InvalidDataException();
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }
}
