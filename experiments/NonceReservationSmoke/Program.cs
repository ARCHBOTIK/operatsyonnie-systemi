using System.Diagnostics;
using System.Reflection;
using System.Text;
using Microsoft.Data.Sqlite;
using SecurePassword.SyncStorage;

var binding = new NonceWriterBinding(Guid.Parse("10000000-0000-4000-8000-000000000001"),
    1, new string('a', 64), 13, 10);
if (args is ["--crash", var childRoot])
{
    new NonceReservationLedger(Path.Combine(childRoot, "local.sqlite"), binding,
        new SyntheticFileAnchor(Path.Combine(childRoot, "anchor.txt"), true)).Reserve();
    return 2; // The synthetic anchor must terminate before returning.
}
if (args.Length != 0) throw new ArgumentException("No arguments expected for the parent smoke.");

var directory = Directory.CreateTempSubdirectory("sp-nonce-crash-");
try
{
    var local = Path.Combine(directory.FullName, "local.sqlite");
    var anchor = Path.Combine(directory.FullName, "anchor.txt");
    File.WriteAllText(anchor, "0", Encoding.ASCII);
    using (var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = local, Pooling = false }.ToString()))
    {
        db.Open();
        using var command = db.CreateCommand();
        command.CommandText = """
            CREATE TABLE nonce_writer (vault TEXT,epoch INTEGER,key_id TEXT,writer INTEGER,budget INTEGER,counter INTEGER);
            INSERT INTO nonce_writer VALUES ($vault,1,$key,13,10,0);
            """;
        command.Parameters.AddWithValue("$vault", binding.Vault.ToString("D"));
        command.Parameters.AddWithValue("$key", binding.KeyId);
        command.ExecuteNonQuery();
    }
    var start = new ProcessStartInfo("dotnet") { UseShellExecute = false };
    start.ArgumentList.Add(Assembly.GetExecutingAssembly().Location);
    start.ArgumentList.Add("--crash");
    start.ArgumentList.Add(directory.FullName);
    using var child = Process.Start(start) ?? throw new InvalidOperationException("Child did not start.");
    if (!child.WaitForExit(20_000))
    {
        child.Kill(entireProcessTree: true);
        child.WaitForExit();
        throw new TimeoutException("Synthetic crash child timed out.");
    }
    if (child.ExitCode != 37 || File.ReadAllText(anchor) != "1")
        throw new InvalidOperationException("Child did not commit the anchor before termination.");
    try
    {
        new NonceReservationLedger(local, binding, new SyntheticFileAnchor(anchor, false)).Reserve();
        throw new InvalidOperationException("Reservation unexpectedly succeeded after process termination.");
    }
    catch (NonceReservationUnavailableException) { }
    Console.WriteLine("PASS: child exited after anchor advance; reopened C# ledger refused the stale counter.");
    Console.WriteLine("LIMIT: synthetic file anchor is test-only; simultaneous rollback of both stores is not protected.");
    return 0;
}
finally { directory.Delete(recursive: true); }

// Single-child fixture only. No concurrency, registration or rollback guarantee.
// This adapter is never compiled into the application or the shared library.
sealed class SyntheticFileAnchor(string path, bool crash) : INonceReservationAnchor
{
    public void Advance(NonceWriterBinding binding, uint expectedCounter)
    {
        if (File.ReadAllText(path) != expectedCounter.ToString(System.Globalization.CultureInfo.InvariantCulture))
            throw new NonceReservationUnavailableException();
        using (var stream = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None))
        {
            var bytes = Encoding.ASCII.GetBytes((expectedCounter + 1).ToString(System.Globalization.CultureInfo.InvariantCulture));
            stream.Write(bytes);
            stream.SetLength(bytes.Length);
            stream.Flush(flushToDisk: true);
        }
        if (crash) Environment.Exit(37);
    }
}
