#!/usr/bin/env python3
"""Build a local admin-preview SBOM; optionally run npm's advisory gate."""
import argparse
import base64
import binascii
import json
from pathlib import Path
import shutil
import subprocess
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
ADMIN = ROOT / "server/sync/admin-preview"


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
    lock = json.loads((ADMIN / "package-lock.json").read_text())
    locked = locked_versions(lock)
    result = subprocess.run(
        [npm, "sbom", "--offline", "--package-lock-only", "--sbom-format=cyclonedx"],
        cwd=ADMIN, check=True, stdout=subprocess.PIPE)
    sbom = json.loads(result.stdout)
    listed = {(c["name"] if not c.get("group") else c["group"] + "/" + c["name"], c["version"])
              for c in sbom["components"]}
    if not locked or listed != locked:
        raise ValueError(f"SBOM differs from lock: {sorted(locked - listed)} missing, "
                         f"{sorted(listed - locked)} unexpected")
    (args.out / "admin.cdx.json").write_bytes(result.stdout)
    print(f"SBOM covers {len(locked)} locked npm name/version pairs")
    if args.audit:
        result = subprocess.run(
            [npm, "audit", "--package-lock-only", "--audit-level=high", "--json"],
            cwd=ADMIN, stdout=subprocess.PIPE, timeout=120)
        (args.out / "npm-audit.json").write_bytes(result.stdout)
        data = json.loads(result.stdout)
        counts = data.get("metadata", {}).get("vulnerabilities", {})
        if result.returncode or data.get("error") or not {"high", "critical"} <= counts.keys():
            raise SystemExit("npm advisory gate failed: unresolved finding or no trustworthy advisory response")
        print(f"npm advisories: high={counts['high']}, critical={counts['critical']}")
    else:
        print("Offline inventory only: no advisory status established")


if __name__ == "__main__":
    main()
