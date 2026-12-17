"""Offline owner tool. Only use a trusted inventory maintained outside Sync HTTP."""
import argparse
import hashlib
import json
from pathlib import Path
import re
from uuid import UUID


def require(condition):
    if not condition:
        raise ValueError("Invalid registry or operation")


def unique(pairs):
    require(len(pairs) == len(dict(pairs)))
    return dict(pairs)


def identifier(value):
    parsed = UUID(value)
    require(parsed.int and str(parsed) == value)
    return value


def digest(lines):
    return hashlib.sha256("\n".join(lines).encode("ascii")).hexdigest()


def review(registry, action, target=None, replacement=None):
    require(set(registry) == {"vault", "epoch", "version", "devices"})
    vault = identifier(registry["vault"])
    epoch, version = registry["epoch"], registry["version"]
    require(type(epoch) is int and 1 <= epoch < 2**31)
    require(type(version) is int and 1 <= version < 2**63)
    require(action in ("rotate", "revoke", "recovery"))
    require((action == "revoke") == (target is not None))
    require((action == "recovery") == (replacement is not None))
    if replacement is not None:
        identifier(replacement)
    devices = registry["devices"]
    require(isinstance(devices, list) and 1 <= len(devices) <= 256)
    rows = {}
    for device in devices:
        require(set(device) == {"id", "role", "p256", "x25519"})
        key, role = identifier(device["id"]), device["role"]
        require(key not in rows and role in ("owner", "editor", "viewer"))
        require(all(re.fullmatch("[0-9a-f]{64}", device[name]) for name in ("p256", "x25519")))
        rows[key] = "|".join((key, role, device["p256"], device["x25519"]))
    require(sum(d["role"] == "owner" for d in devices) == 1)
    if target is not None:
        require(target in rows and rows[target].split("|")[1] != "owner")
        del rows[target]
    context = ["SP056 recipient review v1", vault, str(epoch), str(version), action,
               target or "-", replacement or "-"]
    roster = sorted(rows.values())
    return context, roster, digest([*context, digest(roster)])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("action", choices=["rotate", "revoke", "recovery"])
    parser.add_argument("--target")
    parser.add_argument("--replacement")
    args = parser.parse_args()
    try:
        data = json.loads(args.registry.read_text(encoding="utf-8"), object_pairs_hook=unique)
        context, roster, confirmation = review(data, args.action, args.target, args.replacement)
    except (OSError, ValueError, TypeError, AttributeError):
        parser.error("Cannot verify this inventory or operation")
    print("Vault, epoch, version, action, revoke, replacement")
    print(*context[1:])
    print("Remaining device ID | role | SHA-256 P-256 SPKI | SHA-256 X25519")
    print(*roster, sep="\n")
    print("Confirmation SHA-256")
    print(confirmation)
