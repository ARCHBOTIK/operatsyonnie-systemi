#!/usr/bin/env python3
"""Measure the source-linked projection and the local loopback sync fixture."""
import argparse
import json
from pathlib import Path
import platform
import re
import statistics
import subprocess

ROOT = Path(__file__).resolve().parents[1]
LINE = re.compile(r'^BENCH rows=(\d+) projected_legacy=([\d.]+)ms projected_new=([\d.]+)ms search_model=([\d.]+)ms$', re.M)


def run(*args):
    return subprocess.run(args, cwd=ROOT, check=True, text=True, stdout=subprocess.PIPE).stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--runs", type=int, default=3, choices=range(1, 11))
    parser.add_argument("--reference", type=Path, help="warn on medians above twice the reference")
    args = parser.parse_args()
    project = "experiments/LargeVaultSmoke/LargeVaultSmoke.csproj"
    run("dotnet", "build", project, "-c", "Release", "-p:NuGetAudit=false")
    samples = {"projection": {}, "http": {}}
    for _ in range(args.runs):
        output = run("dotnet", "run", "--project", project, "-c", "Release", "--no-build",
                     "--", "SecurePassword/SecurePassword")
        matches = LINE.findall(output)
        if sorted(int(row[0]) for row in matches) != [1, 1000, 5000, 10000]:
            raise RuntimeError("projection measurements incomplete")
        for size, before, after, search in matches:
            samples["projection"].setdefault(size, []).append(
                dict(legacyMs=float(before), currentMs=float(after), searchMs=float(search)))
        output = run("node", "--test", "server/sync/test/qa-matrix.test.mjs")
        measurements = [json.loads(x) for x in re.findall(r"PERF (\{[^\n]+\})", output)]
        if sorted(row["rows"] for row in measurements) != [0, 1, 1000, 5000, 10000]:
            raise RuntimeError("HTTP measurements incomplete")
        for row in measurements:
            samples["http"].setdefault(str(row.pop("rows")), []).append(row)
    medians = {kind: {size: {metric: statistics.median(x[metric] for x in values)
                             for metric in values[0]}
                      for size, values in groups.items()} for kind, groups in samples.items()}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({"host": platform.system()+" "+platform.machine(),
                       "sdk":run("dotnet", "--version").strip(), "node":run("node", "--version").strip(),
                       "samples":samples,"medians":medians}, indent=2)+"\n")
    if args.reference:
        reference = json.loads(args.reference.read_text())["medians"]
        for kind, metric in (("projection", "currentMs"), ("http", "elapsedMs")):
            for size in ("1000", "10000"):
                cap = 2 * reference[kind][size][metric]
                if medians[kind][size][metric] > cap:
                    print(f"::warning::{kind} {size} {metric} exceeded reference band ({cap:.2f} ms)")
    print(json.dumps(medians))


if __name__ == "__main__":
    main()
