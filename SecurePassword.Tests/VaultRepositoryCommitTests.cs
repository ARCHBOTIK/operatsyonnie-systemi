using Xunit;

namespace SecurePassword.Tests;

public sealed class VaultRepositoryCommitTests
{
    [Theory]
    [InlineData("create", "before,new")]
    [InlineData("update", "new")]
    [InlineData("delete", "")]
    public void FailedCommitPreservesTheLocalVaultAndCanBeRetried(string operation, string after)
    {
        var directory = Directory.CreateTempSubdirectory("sp-commit-test-");
        var keys = new keyManager(Path.Combine(directory.FullName, "keys.dat"));
        var originalHook = FileWorker.TestingFailPointHook;
        try
        {
            keys.CreateKeyFile("synthetic-vault-test");
            string path = Path.Combine(directory.FullName, "notes.dat");
            var repository = new SecureRepository<NoteEntry>(path, keys);
            repository.Add(new NoteEntry { Id = 1, Content = "before" });
            repository.Save();
            byte[] original = File.ReadAllBytes(path);
            FileWorker.TestingFailPointHook = (target, stage) =>
            {
                if (target == path && stage == AtomicWriteStage.BeforeCommit)
                    throw new IOException("Synthetic interruption before commit");
            };

            Assert.Throws<IOException>(() => Apply(repository, operation));
            Assert.Equal(original, File.ReadAllBytes(path));
            Assert.Equal("before", Assert.Single(repository.getAll()).Content);
            Assert.Equal("before", Assert.Single(new SecureRepository<NoteEntry>(path, keys).getAll()).Content);

            FileWorker.TestingFailPointHook = originalHook;
            Apply(repository, operation);
            var reopened = new SecureRepository<NoteEntry>(path, keys);
            Assert.Equal(after, string.Join(",", reopened.getAll().Select(note => note.Content)));
        }
        finally
        {
            FileWorker.TestingFailPointHook = originalHook;
            keys.ClearLoadedKey();
            directory.Delete(recursive: true);
        }
    }

    private static void Apply(SecureRepository<NoteEntry> repository, string operation)
    {
        switch (operation)
        {
            case "create":
                repository.AddAndSave(new NoteEntry { Id = 2, Content = "new" });
                break;
            case "update":
                repository.UpdateAndSave(new NoteEntry { Id = 1, Content = "new" });
                break;
            case "delete":
                Assert.True(repository.RemoveAndSave(1));
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(operation));
        }
    }
}
