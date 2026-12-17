"""Run from the repo root after building IntegratedSyncSmoke in Release."""
import json
import os
from pathlib import Path
import subprocess

from jsonschema import Draft202012Validator
import yaml

root = Path("documents/sync")
specs = [yaml.safe_load((root / "openapi.yaml").read_text(encoding="utf-8")),
         json.loads((root / "openapi.runtime.json").read_text(encoding="utf-8"))]
result = subprocess.run(
    ["node", "--test", "--test-reporter=spec", "--test-name-pattern=wire problems",
     "server/sync/test/enrollment-production.test.mjs"],
    env=dict(os.environ, SP056_CAPTURE_PROBLEMS="1"), check=True, stdout=subprocess.PIPE,
    encoding="utf-8")
rows = [line.partition("SP056-WIRE ")[2] for line in result.stdout.splitlines() if "SP056-WIRE " in line]
subprocess.run(["dotnet", "experiments/IntegratedSyncSmoke/bin/Release/net10.0/IntegratedSyncSmoke.dll",
                "--problems"], input="\n".join(rows)+"\n", check=True, encoding="utf-8")
failures = []
for spec in specs:
    def resolve(obj):
        if isinstance(obj, dict):
            if "$ref" in obj:
                target = spec
                for field in obj["$ref"][2:].split("/"):
                    target = target[field]
                return resolve(target)
            return {k: resolve(v) for k, v in obj.items()}
        return [resolve(v) for v in obj] if isinstance(obj, list) else obj

    for line in rows:
        row = json.loads(line)
        if row["path"] == "/sync/v1/pairing/challenge":
            # Pairing has its own contract and shares the rate limit response.
            response = spec["components"]["responses"]["RateLimited"]
        else:
            responses = spec["paths"][row["path"]]["post"]["responses"]
            response = resolve(responses.get(str(row["status"]), responses["default"]))
        schema = resolve(response["content"][row["media"]]["schema"])
        if not Draft202012Validator(schema).is_valid(json.loads(row["raw"])):
            failures.append((row["path"], row["status"]))
        if row["status"] == 429:
            header = response["headers"]["Retry-After"]
            if not header["required"] or not row["retry"].isdigit():
                raise ValueError("Missing or invalid Retry-After")
            Draft202012Validator(header["schema"]).validate(int(row["retry"]))
if failures:
    raise ValueError(f"Wire responses outside Problem schema: {failures}")
print(f"PASS {len(rows)} responses against both OpenAPI contracts")
