from pathlib import Path
import ipaddress
import re
import subprocess

DIGEST = re.compile(r"[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}")
LAN_RANGES = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
LAN_NAME = re.compile(r"(?=.{1,190}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+home\.arpa")

def validate(settings, mode):
    if mode not in ("base","lan","internet"):
        raise ValueError("invalid mode")
    names = ("NODE_IMAGE",) if mode == "base" else ("NODE_IMAGE","CADDY_IMAGE")
    if any(not DIGEST.fullmatch(settings.get(name,"")) for name in names):
        raise ValueError("set a full sha256 digest for every selected image")
    if mode == "lan":
        try:
            ip = ipaddress.IPv4Address(settings.get("LAN_BIND_IP",""))
        except ValueError:
            raise ValueError("explicit private LAN IPv4 is required") from None
        if not any(ip in net and ip not in (net.network_address,net.broadcast_address) for net in LAN_RANGES):
            raise ValueError("LAN must bind a private RFC1918 IPv4 interface")
        if not LAN_NAME.fullmatch(settings.get("LAN_RELAY_NAME","")):
            raise ValueError("set a dedicated home.arpa DNS name")
    source = Path(settings.get("PILOT_RELAY_ROOT",""))
    expected = Path(__file__).resolve().parent
    if not source.is_absolute() or not (source/"relay.mjs").is_file() or settings.get("DEPLOY_FILES") != str(expected):
        raise ValueError("set exact absolute pilot and deployment paths")
    result = subprocess.run(["git","-C",str(source),"diff","--quiet","cc17ca0","--","relay.mjs"],check=False)
    if result.returncode:
        raise ValueError("pilot relay.mjs does not match the reviewed local revision")

if __name__ == "__main__":
    import os
    import sys
    if len(sys.argv) != 2:
        raise SystemExit("usage: preflight.py base|lan|internet")
    try:
        validate(os.environ,sys.argv[1])
    except ValueError as exc:
        raise SystemExit(str(exc))
    print("Preflight passed; no deployment performed.")
