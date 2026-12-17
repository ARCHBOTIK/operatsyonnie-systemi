"""Render the complete opt-in Node API, including its loopback probes."""
from pathlib import Path
import json
import sys
import yaml

ROOT = Path(__file__).parent
PROBES = {"health":"syncLiveness","readiness":"syncReadiness"}

def render():
    spec = yaml.safe_load((ROOT/"openapi.yaml").read_text(encoding="utf-8"))
    spec["info"] = {
        "title":"Secure Password Sync API: isolated Node fixture",
        "version":"1.0.0-fixture",
        "description":"Opt-in Node runtime. Enrollment operations require explicit trusted genesis; disabled otherwise. No production deployment accepted.",
    }
    spec["servers"]=[{"url":"http://127.0.0.1:{port}","variables":{"port":{"default":"8080"}}}]
    paths=spec["paths"]
    for path,name in PROBES.items():
        paths[f"/sync/v1/{path}"]={"get":{
            "operationId":name,"security":[],
            "summary":"Report process liveness" if path=="health" else "Check fixture storage readiness",
            "responses":{"200":{"description":"Probe successful",
                "content":{"application/json":{"schema":{"type":"object","required":["ok"],
                    "additionalProperties":False,"properties":{"ok":{"const":True}}}}}},
                "429":{"$ref":"#/components/responses/RateLimited"},
                **({"503":{"$ref":"#/components/responses/Problem"}} if path=="readiness" else {})},
        }}
    return spec

if __name__=="__main__":
    json.dump(render(),sys.stdout,ensure_ascii=False,indent=2)
    print()
