using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Xunit;

namespace SecurePassword.Tests;

public sealed class LegacyVaultStageTests : IDisposable
{
    private const string Password = "Synthetic-vault-migration-only!";
    private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory("sp-legacy-stage-");
    private string Source => Path.Combine(directory.FullName, "isolated-copy");
    private string Target => Path.Combine(directory.FullName, "migration.spstage");

    [Fact]
    public void RealNativeFilesReopenWithStableIdsAndDiscardLeavesAllCategoriesReadable()
    {
        WriteNativeCopy();
        var original = HashSourceFiles();
        var vault = Guid.NewGuid();
        var first = LegacyVaultStage.Prepare(Source, Target, vault, Password);
        Assert.Equal(vault, first.Vault);
        Assert.Equal(3, first.Records.Length);
        Assert.All(first.Records, entry => Assert.Equal(1, entry.LegacyId));
        Assert.Equal(3, first.Records.Select(r => r.RecordId).Distinct().Count());

        var reopened = LegacyVaultStage.Verify(Source, Target, Password);
        Assert.Equal(first.Source, reopened.Source);
        Assert.Equal(first.Records.Select(r => r.RecordId), reopened.Records.Select(r => r.RecordId));
        Assert.Equal("synthetic-password", reopened.Records[0].Data.GetProperty("Password").GetString());
        Assert.Equal("synthetic-card", reopened.Records[1].Data.GetProperty("CardHolder").GetString());
        Assert.Equal("Синтетическая заметка", reopened.Records[2].Data.GetProperty("Content").GetString());
        Assert.Equal("2030-07-14", reopened.Records[0].Data.GetProperty("SecretDueDate").GetString());
        Assert.DoesNotContain("synthetic-password", Encoding.UTF8.GetString(File.ReadAllBytes(Target)));
        Assert.Throws<IOException>(() => LegacyVaultStage.Prepare(Source, Target, vault, Password));

        LegacyVaultStage.RollbackPreparation(Source, Target, Password);
        Assert.False(File.Exists(Target));
        Assert.Equal(original, HashSourceFiles());
        var keys = new keyManager(Path.Combine(Source, "keys.dat"));
        keys.LoadKeyFile(Password);
        try
        {
            Assert.Equal("synthetic-password", new SecureRepository<PasswordEntry>(Path.Combine(Source, "passwords.dat"), keys).getAll().Single().Password);
            Assert.Equal("synthetic-card", new SecureRepository<CardEntry>(Path.Combine(Source, "cards.dat"), keys).getAll().Single().CardHolder);
            Assert.Equal("Синтетическая заметка", new SecureRepository<NoteEntry>(Path.Combine(Source, "notes.dat"), keys).getAll().Single().Content);
        }
        finally { keys.ClearLoadedKey(); }
    }

    [Fact]
    public void LegacyKeyIsReadWithoutKdfUpgradeAndWrongPasswordDoesNotPublish()
    {
        WriteNativeCopy(useOldKey: true);
        var original = HashSourceFiles();
        Assert.ThrowsAny<CryptographicException>(() => LegacyVaultStage.Prepare(Source, Target, Guid.NewGuid(), "different password"));
        Assert.False(File.Exists(Target));
        Assert.Single(Directory.GetFileSystemEntries(directory.FullName));
        var staged = LegacyVaultStage.Prepare(Source, Target, Guid.NewGuid(), Password);
        Assert.Equal(3, staged.Records.Length);
        Assert.Equal(original, HashSourceFiles());
        Assert.ThrowsAny<CryptographicException>(() => LegacyVaultStage.Verify(Source, Target, "different password"));
    }

    [Fact]
    public void CancelledAndDamagedStagesNeverReplaceNativeFiles()
    {
        WriteNativeCopy();
        var original = HashSourceFiles();
        Assert.Throws<OperationCanceledException>(() =>
            LegacyVaultStage.Prepare(Source, Target, Guid.NewGuid(), Password, new CancellationToken(canceled: true)));
        Assert.False(File.Exists(Target));
        Assert.Throws<ArgumentException>(() => LegacyVaultStage.Prepare(Source,
            Path.Combine(Source, "wrong.spstage"), Guid.NewGuid(), Password));
        LegacyVaultStage.Prepare(Source, Target, Guid.NewGuid(), Password);
        using (var zip = ZipFile.Open(Target, ZipArchiveMode.Update))
        using (var encrypted = zip.GetEntry("staging-data")!.Open())
        {
            int first = encrypted.ReadByte();
            encrypted.Position = 0;
            encrypted.WriteByte((byte)(first ^ 1));
        }
        Assert.ThrowsAny<CryptographicException>(() => LegacyVaultStage.Verify(Source, Target, Password));
        Assert.Equal(original, HashSourceFiles());
    }

    [Fact]
    public void AStageCannotBeReusedAfterTheSourceChanges()
    {
        WriteNativeCopy();
        LegacyVaultStage.Prepare(Source, Target, Guid.NewGuid(), Password);
        var keys = new keyManager(Path.Combine(Source, "keys.dat"));
        keys.LoadKeyFile(Password);
        try
        {
            var notes = new SecureRepository<NoteEntry>(Path.Combine(Source, "notes.dat"), keys);
            notes.UpdateAndSave(new NoteEntry { Id = 1, Content = "New synthetic revision" });
        }
        finally { keys.ClearLoadedKey(); }
        var changed = HashSourceFiles();
        Assert.Throws<InvalidDataException>(() => LegacyVaultStage.Verify(Source, Target, Password));
        Assert.Equal(changed, HashSourceFiles());
    }

    private void WriteNativeCopy(bool useOldKey = false)
    {
        Directory.CreateDirectory(Source);
        var path = Path.Combine(Source, "keys.dat");
        var keys = new keyManager(path);
        keys.CreateKeyFile(Password);
        try
        {
            new SecureRepository<PasswordEntry>(Path.Combine(Source, "passwords.dat"), keys).AddAndSave(new PasswordEntry
            {
                Id = 1, Title = "Synthetic password", Password = "synthetic-password", SecretDueDate = new DateOnly(2030, 7, 14),
            });
            new SecureRepository<CardEntry>(Path.Combine(Source, "cards.dat"), keys).AddAndSave(new CardEntry
            {
                Id = 1, Title = "Synthetic card", CardHolder = "synthetic-card", CardNumber = "0000000000000000",
            });
            new SecureRepository<NoteEntry>(Path.Combine(Source, "notes.dat"), keys).AddAndSave(new NoteEntry
            {
                Id = 1, Title = "Synthetic note", Content = "Синтетическая заметка",
            });
            if (useOldKey)
            {
                var packed = keyManager.CreatePackedKeyFile(keys.GetDEK(), Password, new ArgonParameters(2048, 2, 1));
                keyManager.ReadKeyFile(packed, out var salt, out var wrapped, out _);
                File.WriteAllBytes(path, [..salt, ..wrapped]);
            }
        }
        finally { keys.ClearLoadedKey(); }
    }

    private string[] HashSourceFiles() => Directory.GetFiles(Source).Order().Select(path =>
        Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)))).ToArray();

    public void Dispose() => directory.Delete(recursive: true);
}
