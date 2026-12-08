"""Run the existing synthetic Python sync suites with separate evidence logs."""
import argparse
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SUITES = (
    "tests/sync_contract",
    "experiments/causal_merge",
    "experiments/device_revocation",
    "experiments/nonce_ledger",
    "experiments/pairing_policy",
    "experiments/record_identity",
    "experiments/sync_pages",
    "experiments/tombstone_policy",
    "experiments/version_gate",
    "server/deploy",
    "server/sync/backup",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reports", type=Path, required=True)
    args = parser.parse_args()
    args.reports.mkdir(parents=True, exist_ok=True)
    failed = []
    for suite in SUITES:
        log = args.reports / (suite.replace("/", "-") + ".log")
        with log.open("w", encoding="utf-8") as output:
            result = subprocess.run(
                [sys.executable, "-B", "-m", "unittest", "discover", "-s", suite, "-p", "test_*.py", "-v"],
                cwd=ROOT, stdout=output, stderr=subprocess.STDOUT, timeout=120,
            )
        print(f"{suite}: exit={result.returncode}; {log}", flush=True)
        if result.returncode:
            failed.append(suite)
    if failed:
        raise SystemExit("Failed suites: " + ", ".join(failed))


if __name__ == "__main__":
    main()
