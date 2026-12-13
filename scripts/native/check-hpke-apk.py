"""Verify the shipped APK bytes, independently of the MSBuild item list."""
from hashlib import sha256
import json
from pathlib import Path
import sys
from zipfile import ZipFile

if len(sys.argv) != 2:
    raise SystemExit("Supply a Release APK")
root = Path(__file__).resolve().parents[2]
manifest = json.loads((root / "documents/sync/native-hpke-manifest.json").read_text())
abis = {"android-arm64": "arm64-v8a", "android-x64": "x86_64"}
entries = {a["runtime"]: a for a in manifest["artifacts"]}
with ZipFile(sys.argv[1]) as apk:
    expected = {}
    for runtime, abi in abis.items():
        artifact = entries[runtime]
        expected[f"lib/{abi}/libsecurepassword_hpke.so"] = artifact["sha256"]
        expected["assets/licenses/LICENSE-OpenSSL.txt"] = artifact["licenseSha256"]
    actual = [name for name in apk.namelist()
              if name.endswith(("/libsecurepassword_hpke.so", "/LICENSE-OpenSSL.txt"))]
    if sorted(actual) != sorted(expected):
        raise SystemExit(f"HPKE APK entry mismatch: {actual}")
    for path, digest in expected.items():
        if sha256(apk.read(path)).hexdigest() != digest:
            raise SystemExit(f"HPKE APK hash mismatch: {path}")
        print(f"PASS {path} {digest}")
