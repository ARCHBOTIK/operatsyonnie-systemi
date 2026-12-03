using System.Diagnostics;
using System.Reflection;
using SecurePassword;

const string Old = "synthetic current fixture";
const string New = "synthetic replacement fixture";
const int KilledAtCommit = 42;

if (args is ["child", string target, string archive, string boundary])
{
    FileWorker.TestingAppDataDirectory = target;
    var fail = Enum.Parse<TransactionFailPoint>(boundary);
    VaultImportTransaction.TestingFailPointHook = (_, step, _) =>
    {
        if (step == fail) Environment.Exit(KilledAtCommit);
    };
    VaultBackup.Restore(File.ReadAllBytes(archive), New, () => true, default);
    throw new Exception("Injected boundary was never reached.");
}

string root = Path.Combine(Path.GetTempPath(), "snapshot-crash-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);
try
{
    string source = Path.Combine(root, "source");
    string live = Path.Combine(root, "target");
    Directory.CreateDirectory(source);
    Directory.CreateDirectory(live);
    FileWorker.TestingAppDataDirectory = source;
    var sourceKeys = CreateVault(source, New, "replacement");
    byte[] expected = VaultBackup.Capture(sourceKeys);
    sourceKeys.ClearLoadedKey();
    string backup = Path.Combine(root, "separate.spb");
    using (var file = new FileStream(backup, FileMode.CreateNew, FileAccess.Write))
    {
        file.Write(expected);
        file.Flush(flushToDisk: true);
    }
    await using (var read = File.OpenRead(backup))
        await VaultBackup.VerifyWrittenAsync(read, expected);

    FileWorker.TestingAppDataDirectory = live;
    var initialKeys = CreateVault(live, Old, "original");
    var original = VaultImportTransaction.VaultFiles.ToDictionary(f => f, f => FileWorker.readFile(f));
    initialKeys.ClearLoadedKey();

    foreach (var fail in new[] { TransactionFailPoint.AfterFileReplaced, TransactionFailPoint.BeforeCommitted })
    {
        var processPath = Environment.ProcessPath ?? throw new Exception("Missing process executable.");
        ProcessStartInfo info = new(processPath) { UseShellExecute = false };
        if (Path.GetFileNameWithoutExtension(processPath) == "dotnet")
            info.ArgumentList.Add(Assembly.GetExecutingAssembly().Location);
        foreach (var arg in new[] { "child", live, backup, fail.ToString() })
            info.ArgumentList.Add(arg);
        using var child = Process.Start(info) ?? throw new Exception("Cannot start process.");
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        try { await child.WaitForExitAsync(deadline.Token); }
        catch (OperationCanceledException) { child.Kill(entireProcessTree: true); await child.WaitForExitAsync(); throw; }
        Check(child.ExitCode == KilledAtCommit, "exit status confirms fault boundary");
        Check(original.Any(pair => !pair.Value.SequenceEqual(FileWorker.readFile(pair.Key))),
            "process exited after changing at least one live file");
        VaultImportTransaction.RecoverPendingTransactions();
        VaultImportTransaction.RecoverPendingTransactions(); // repeat is harmless
        Check(original.All(pair => pair.Value.SequenceEqual(FileWorker.readFile(pair.Key))),
            $"startup recovery from {fail} restores every original encrypted file");
        VerifyVault(live, Old, "original");
    }

    VaultBackup.Restore(File.ReadAllBytes(backup), New, () => true, default);
    VaultImportTransaction.RecoverPendingTransactions();
    VerifyVault(live, New, "replacement");
    Check(expected.SequenceEqual(File.ReadAllBytes(backup)), "verified export stays unchanged through restart and restore");
}
finally
{
    FileWorker.TestingAppDataDirectory = null;
    Directory.Delete(root, true);
}

static keyManager CreateVault(string dir, string password, string label)
{
    var keys = new keyManager(Path.Combine(dir,"keys.dat"));
    keys.CreateKeyFile(password);
    new SecureRepository<PasswordEntry>("passwords.dat",keys).InsertAndSave(new() { Title = label+"-password" });
    new SecureRepository<CardEntry>("cards.dat",keys).InsertAndSave(new() { Title = label+"-card" });
    new SecureRepository<NoteEntry>("notes.dat",keys).InsertAndSave(new() { Title = label+"-note" });
    return keys;
}

static void VerifyVault(string dir, string password, string label)
{
    var keys = new keyManager(Path.Combine(dir,"keys.dat"));
    keys.LoadKeyFile(password);
    try
    {
        Check(new SecureRepository<PasswordEntry>("passwords.dat",keys).getAll().Single().Title == label+"-password"
            && new SecureRepository<CardEntry>("cards.dat",keys).getAll().Single().Title == label+"-card"
            && new SecureRepository<NoteEntry>("notes.dat",keys).getAll().Single().Title == label+"-note",
            $"all three {label} categories open");
    }
    finally { keys.ClearLoadedKey(); }
}
static void Check(bool success, string label)
{
    if (!success) throw new InvalidOperationException(label);
    Console.WriteLine("PASS " + label);
}
