#!/usr/bin/env python3
"""Check locked npm/native inventories; optionally run npm's advisory gate."""
import argparse
import base64
import binascii
import json
import hashlib
from pathlib import Path
import shutil
import subprocess
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
ADMIN = ROOT / "server/sync/admin-preview"
NONCE = ROOT / "server/sync/nonce-authority"


def native_inventory(out):
    manifest = json.loads((ROOT / "documents/sync/native-hpke-manifest.json").read_text())
    if (manifest["version"] != "3.5.10" or manifest["license"] != "Apache-2.0"
            or manifest["sourceSha256"] != "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"):
        raise ValueError("Unexpected native HPKE source inventory")
    components = [{"type": "library", "name": "openssl", "version": manifest["version"],
                   "licenses": [{"license": {"id": manifest["license"]}}],
                   "hashes": [{"alg": "SHA-256", "content": manifest["sourceSha256"]}],
                   "externalReferences": [{"type": "distribution", "url": manifest["source"]}]}]
    catalog = (ROOT / "SecurePassword/SyncStorage/Hpke/PackagedHpkeProvider.cs").read_text(encoding="utf-8")
    abis = {"android-arm64": "arm64-v8a", "android-x64": "x86_64"}
    if (sorted(a["runtime"] for a in manifest["artifacts"]) != sorted([*abis, "win-x64"])
            or manifest["androidMinSdk"] != 24 or manifest["androidNdk"] != "27.2.12479018"):
        raise ValueError("Missing native artifacts or unexpected Android target")
    for artifact in manifest["artifacts"]:
        path = ROOT / artifact["path"]
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != artifact["sha256"]:
            raise ValueError(f"Native artifact missing or modified: {path}")
        if hashlib.sha256((ROOT / artifact["licenseFile"]).read_bytes()).hexdigest() != artifact["licenseSha256"]:
            raise ValueError("Native artifact license mismatch")
        provenance = json.loads((ROOT / artifact["provenance"]).read_text())
        runtime = artifact["runtime"]
        if runtime in abis and (provenance["abi"] != abis[runtime] or provenance["minSdk"] != 24
                               or provenance["ndk"] != manifest["androidNdk"]
                               or path != ROOT / "native/hpke" / runtime / "libsecurepassword_hpke.so"):
            raise ValueError("Unexpected Android ABI, toolchain or library")
        if (any(provenance[k] != manifest[k] for k in ("version", "source", "sourceSha256", "license"))
                or any(provenance[k] != artifact[k] for k in ("runtime", "sha256"))
                or provenance["file"] != path.name or artifact["sha256"] not in catalog
                or (artifact["runtime"] == "win-x64" and provenance["asm"] is not True)):
            raise ValueError("Native provenance or approved catalog mismatch")
        components.append({"type": "file", "name": artifact["runtime"], "version": manifest["version"],
                           "hashes": [{"alg": "SHA-256", "content": artifact["sha256"]}]})
    (out / "native.cdx.json").write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5",
                                                   "version": 1, "components": components}, indent=2))
    (out / "native-acceptance.json").write_text(json.dumps(manifest, indent=2))
    print(f"Native inventory: {len(manifest['artifacts'])} approved platform artifacts")


def locked_versions(lock):
    versions = set()
    for path, package in lock["packages"].items():
        if not path:
            continue
        endpoint = urlsplit(package.get("resolved", ""))
        algorithm, _, encoded = package.get("integrity", "").partition("-")
        try:
            digest = base64.b64decode(encoded, validate=True)
        except binascii.Error:
            digest = b""
        if (endpoint.scheme != "https" or endpoint.netloc != "registry.npmjs.org"
                or endpoint.query or endpoint.fragment
                or algorithm != "sha512" or len(digest) != 64):
            raise ValueError(f"{path}: expected an HTTPS npm registry tarball and SHA-512 lock integrity")
        versions.add((package.get("name") or path.rsplit("node_modules/", 1)[-1],
                      package["version"]))
    return versions


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--audit", action="store_true",
                        help="query npm advisory API for these public dependencies, including dev dependencies")
    args = parser.parse_args()
    npm = shutil.which("npm")
    if npm is None:
        raise SystemExit("npm is required for the supply-chain checks")
    args.out.mkdir(parents=True, exist_ok=True)
    native_inventory(args.out)
    for label, directory in (("admin", ADMIN), ("nonce-authority", NONCE)):
        npm_inventory(npm, label, directory, args.out, args.audit)


def npm_inventory(npm, label, directory, out, audit):
    lock = json.loads((directory / "package-lock.json").read_text())
    locked = locked_versions(lock)
    result = subprocess.run(
        [npm, "sbom", "--offline", "--package-lock-only", "--sbom-format=cyclonedx"],
        cwd=directory, check=True, stdout=subprocess.PIPE)
    sbom = json.loads(result.stdout)
    listed = {(c["name"] if not c.get("group") else c["group"] + "/" + c["name"], c["version"])
              for c in sbom["components"]}
    if not locked or listed != locked:
        raise ValueError(f"SBOM differs from lock: {sorted(locked - listed)} missing, "
                         f"{sorted(listed - locked)} unexpected")
    (out / f"{label}.cdx.json").write_bytes(result.stdout)
    licenses = [{"name": name, "version": version,
                 "license": next((p.get("license", "UNKNOWN") for k, p in lock["packages"].items()
                                  if k and (p.get("name") or k.rsplit("node_modules/", 1)[-1]) == name
                                  and p["version"] == version), "UNKNOWN")}
                for name, version in sorted(locked)]
    if any(p["license"] == "UNKNOWN" for p in licenses):
        raise ValueError(f"{label}: dependency license missing")
    (out / f"{label}-licenses.json").write_text(json.dumps(licenses, indent=2))
    print(f"{label}: SBOM covers {len(locked)} locked npm name/version pairs")
    if audit:
        result = subprocess.run(
            [npm, "audit", "--package-lock-only", "--audit-level=high", "--json"],
            cwd=directory, stdout=subprocess.PIPE, timeout=120)
        (out / ("npm-audit.json" if label == "admin" else f"{label}-audit.json")).write_bytes(result.stdout)
        data = json.loads(result.stdout)
        counts = data.get("metadata", {}).get("vulnerabilities", {})
        if result.returncode or data.get("error") or not {"high", "critical"} <= counts.keys():
            raise SystemExit("npm advisory gate failed: unresolved finding or no trustworthy advisory response")
        print(f"npm advisories: high={counts['high']}, critical={counts['critical']}")
    else:
        print("Offline inventory only: no advisory status established")


if __name__ == "__main__":
    main()
