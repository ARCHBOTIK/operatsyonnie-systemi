"""Synthetic installed checks after hpke-device.sh, with a loopback-only server."""
import json
import os
import subprocess
import time
import uuid
from pathlib import Path

PACKAGE = "com.hillariot.vaultpass.hpkeinterop1205"
ROOT = Path(__file__).resolve().parents[2]


def adb(*args):
    return subprocess.check_output(["adb", *args], timeout=115, text=True).strip()


def phase(name, port=0):
    adb("shell", "am", "force-stop", PACKAGE)
    before = time.time_ns() // 1_000_000
    stamp = adb("shell", "date", "+%s%N")
    after = time.time_ns() // 1_000_000
    if stamp.isdecimal() and len(stamp) == 19:
        device = int(stamp) // 1_000_000
        print(f"{name} host-minus-device clock interval (ms): {before-device} .. {after-device}", flush=True)
    result = adb("shell", "am", "instrument", "-w", "-e", "phase", name,
                 "-e", "port", str(port), f"{PACKAGE}/{PACKAGE}.Runner")
    print(result, flush=True)
    if f"PASS installed {name}" not in result.splitlines():
        raise RuntimeError(f"Failed {name}")


def main():
    if os.environ.get("SP056_DYNAMODB_LOCAL") != "http://127.0.0.1:18756":
        raise RuntimeError("Start DynamoDB Local on port 18756 first")
    phase("bootstrap")
    owner = json.loads(adb("exec-out", "run-as", PACKAGE, "cat", "files/genesis.json"))
    authority = str(uuid.UUID(adb("exec-out", "run-as", PACKAGE, "cat", "files/authority.txt")))
    server = subprocess.Popen(["node", "server/sync/test-fixtures/enrollment-dotnet-server.mjs"],
                              cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    port = None
    try:
        print(json.dumps(dict(synthetic=True, origin="https://sync.example", localNonce=True,
                              authorityId=authority, owner=owner)), file=server.stdin, flush=True)
        ready = json.loads(server.stdout.readline())
        if ready["authorityId"] != authority:
            raise RuntimeError("Authority mismatch")
        port = int(adb("reverse", "tcp:0", f"tcp:{int(ready['port'])}"))
        phase("enroll", port)
        phase("resume", port)
        phase("invalidated")
        print('{"stop":true}', file=server.stdin, flush=True)
        server.stdin.close()
        if server.wait(timeout=15):
            raise RuntimeError("Test server failed")
    finally:
        if server.poll() is None:
            server.terminate()
            server.wait(timeout=10)
        if port is not None:
            adb("reverse", "--remove", f"tcp:{port}")


if __name__ == "__main__":
    main()
