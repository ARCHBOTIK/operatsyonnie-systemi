"""Launch a synthetic, unpackaged MAUI test copy. Requires Node 24 and DynamoDB Local."""
import io
import json
import os
import sys
from pathlib import Path
import subprocess
import tempfile
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]
TFM = "net10.0-windows10.0.19041.0"
START = """
namespace SecurePassword;
internal static class StageFourProbe
{
    internal static readonly string Root = Environment.GetEnvironmentVariable("SP056_PROBE_ROOT")!;
    public static async Task Run()
    {
        try
        {
            await NativeHpkeInterop.InstalledChecks.Run(Root, Environment.GetEnvironmentVariable("SP056_PHASE")!,
                int.Parse(Environment.GetEnvironmentVariable("SP056_PORT")!));
            File.WriteAllText(Path.Combine(Root, Environment.GetEnvironmentVariable("SP056_PHASE")! + ".pass"), "PASS");
            Environment.Exit(0);
        }
        catch (Exception e)
        {
            File.WriteAllText(Path.Combine(Root, "failure.txt"), NativeHpkeInterop.InstalledChecks.Step + " " + e.GetType().Name + " " + e.StackTrace);
            Environment.Exit(1);
        }
    }
}
"""


def main():
    if os.name != "nt" or os.environ.get("SP056_DYNAMODB_LOCAL") != "http://127.0.0.1:18756":
        raise RuntimeError("Requires Windows and an isolated DynamoDB Local on port 18756")
    tests = ROOT / "SecurePassword.Tests/TestResults"
    tests.mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="sp056-", dir=tests))
    print(work, flush=True)
    roots = ("SecurePassword/SecurePassword", "SecurePassword/SyncStorage", "native/hpke/win-x64")
    snapshot = len(sys.argv) == 3 and sys.argv[1] == "--snapshot"
    if snapshot:
        # A standalone source snapshot has no .git. Never copy bin, obj or test data.
        with zipfile.ZipFile(sys.argv[2]) as files:
            for name in files.namelist():
                if name.startswith(tuple(r + "/" for r in roots)):
                    if (ROOT / name).read_bytes() != files.read(name):
                        raise RuntimeError("Snapshot mismatch: " + name)
                    files.extract(name, work)
    else:
        source = subprocess.check_output(["git", "archive", "--format=zip", "HEAD", *roots], cwd=ROOT)
        with zipfile.ZipFile(io.BytesIO(source)) as files:
            files.extractall(work)
    if sys.argv[1:] == ["--working-tree"]:
        # An uncommitted acceptance build may overlay only app/library sources.
        paths = subprocess.check_output(["git", "ls-files", "-z", "--cached", "--others",
                                         "--exclude-standard", "--", "SecurePassword/SecurePassword",
                                         "SecurePassword/SyncStorage"], cwd=ROOT).decode().split("\0")
        for name in paths:
            if name and Path(name).suffix in {".cs", ".csproj", ".xaml"}:
                target = work / name
                target.parent.mkdir(exist_ok=True, parents=True)
                target.write_bytes((ROOT / name).read_bytes())
    app = work / "SecurePassword/SecurePassword"
    prefix = "sp056-" + uuid.uuid4().hex + "."
    probe = ROOT / "experiments/NativeHpkeInterop/Android/InstalledChecks.cs"
    (app / "InstalledChecks.cs").write_bytes(probe.read_bytes())
    for path in app.rglob("*.cs"):
        text = path.read_text(encoding="utf-8-sig")
        text = text.replace("FileSystem.AppDataDirectory", "SecurePassword.StageFourProbe.Root")
        for key in ("securepassword.", "lock_on_", "test."):
            text = text.replace('"' + key, '"' + prefix + key)
        if path == app / "App.xaml.cs":
            if text.count("return window;") != 1:
                raise RuntimeError("Unexpected startup")
            text = text.replace("return window;", "window.Created += async (_,_) => await StageFourProbe.Run(); return window;")
        path.write_text(text, encoding="utf-8")
    (app / "StageFourProbe.cs").write_text(START, encoding="utf-8")
    subprocess.run(["dotnet", "build", "SecurePassword.csproj", "-c", "Release", "-f", TFM,
                    "-p:TargetFrameworks=" + TFM, "-p:RuntimeIdentifierOverride=win-x64",
                    "-p:WindowsPackageType=None", "-p:EnableSourceControlManagerQueries=false",
                    *(["-p:ApplicationId=com.hillariot.vaultpass.sp057test", "-p:SP057Acceptance=true"]
                      if snapshot else ["-p:ApplicationId=com.hillariot.vaultpass.sp056test",
                                        "-p:Company=SP056Isolated", "-p:ApplicationTitle=SP056Test"])], check=True, cwd=app)
    data = work / "synthetic"
    data.mkdir()

    def phase(name, port=0):
        env = dict(os.environ, SP056_PROBE_ROOT=str(data), SP056_PHASE=name, SP056_PORT=str(port))
        exe = app / "bin/Release" / TFM / "win-x64/VaultPass.exe"
        startup = subprocess.STARTUPINFO()
        startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startup.wShowWindow = subprocess.SW_HIDE
        subprocess.run([exe], cwd=exe.parent, env=env, check=True, timeout=115, startupinfo=startup)
        if not (data / (name + ".pass")).is_file():
            raise RuntimeError("Missing completion marker")
        print("PASS installed Windows", name, flush=True)

    phase("bootstrap")
    owner = json.loads((data / "genesis.json").read_text())
    authority = str(uuid.UUID((data / "authority.txt").read_text()))
    server = subprocess.Popen(["node", "server/sync/test-fixtures/enrollment-dotnet-server.mjs"],
                              cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        print(json.dumps(dict(synthetic=True, origin="https://sync.example", localNonce=True,
                              authorityId=authority, owner=owner)), file=server.stdin, flush=True)
        ready = json.loads(server.stdout.readline())
        if ready["authorityId"] != authority:
            raise RuntimeError("Authority mismatch")
        phase("enroll", ready["port"])
        phase("resume", ready["port"])
        phase("invalidated")
        print('{"stop":true}', file=server.stdin, flush=True)
        server.stdin.close()
        if server.wait(timeout=15):
            raise RuntimeError("Test server failed")
    finally:
        if server.poll() is None:
            server.terminate()
            server.wait(timeout=10)


if __name__ == "__main__":
    main()
