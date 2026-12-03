"""Render only the implemented, isolated Node fixture API from the design spec."""
from copy import deepcopy
from pathlib import Path
import json
import sys
import yaml

ROOT = Path(__file__).parent
OPERATIONS = {
    "/sync/v1/capabilities": ("get",),
    "/sync/v1/vaults/{vaultId}/changes": ("get","post"),
    "/sync/v1/vaults/{vaultId}/acknowledgements": ("post",),
}
PROBES = {"health":"syncLiveness","readiness":"syncReadiness"}

def render():
    spec = yaml.safe_load((ROOT/"openapi.yaml").read_text())
    spec["info"] = {
        "title":"Secure Password Sync API: isolated Node fixture",
        "version":"1.0.0-fixture",
        "description":"Loopback test only. Disabled by default. No public enrollment, admin, or verified production deployment.",
    }
    spec["servers"]=[{"url":"http://127.0.0.1:{port}","variables":{"port":{"default":"8080"}}}]
    paths={}
    old=spec["paths"]
    for path,methods in OPERATIONS.items():
        paths[path]={key:deepcopy(value) for key,value in old[path].items() if key=="parameters" or key in methods}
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
    spec["paths"]=paths
    for name in ("Enrollment","EnrollmentReceipt"):
        spec["components"]["schemas"].pop(name,None)
    spec["components"]["securitySchemes"].pop("enrollmentBearer",None)
    return spec

if __name__=="__main__":
    json.dump(render(),sys.stdout,ensure_ascii=False,indent=2)
    print()
