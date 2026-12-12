#!/usr/bin/env python3
"""Validate readelf reports before platform acceptance; never approves a catalog."""
import re
import hashlib
import sys
from pathlib import Path
targets = {"x86_64": "X86-64", "arm64-v8a": "AArch64"}
if not sys.argv[1:]:
    raise SystemExit("Supply an Android ABI report directory")
export_map = Path(__file__).resolve().parents[2] / "experiments/NativeHpkeInterop/exports.map"
expected = set(re.findall(r"^\s+(\w+);",export_map.read_text(),re.M))
for directory in map(Path, sys.argv[1:]):
    text=(directory/'elf.txt').read_text()
    if directory.name not in targets or not re.search(r'Machine:.*'+targets[directory.name],text,re.I):
        raise SystemExit("ABI mismatch")
    if set((directory/"exports.txt").read_text().split()) != expected:
        raise SystemExit("Unexpected Android HPKE exports")
    library=directory/"libsecurepassword_hpke.so"
    if (directory/'SHA256SUMS').read_text().strip() != hashlib.sha256(library.read_bytes()).hexdigest()+"  "+library.name:
        raise SystemExit("Native hash mismatch")
    needed=set(re.findall(r'\(NEEDED\).*?\[([^]]+)\]',text))
    if needed-{'libc.so','libdl.so','liblog.so','libm.so'}:
        raise SystemExit(f'Unexpected ELF dependency: {needed}')
    if re.search(r'\((RPATH|RUNPATH|TEXTREL)\)',text) or 'GNU_RELRO' not in text or 'BIND_NOW' not in text:
        raise SystemExit('Missing Android ELF hardening')
    stack=next((line for line in text.splitlines() if 'GNU_STACK' in line),'')
    if not stack or re.search(r'\bRWE\b',stack):
        raise SystemExit('Executable or missing GNU_STACK')
    loads=[line.split()[-1] for line in text.splitlines() if line.strip().startswith('LOAD')]
    if not loads or any(int(a,16)<16384 for a in loads):
        raise SystemExit('Android library requires 16 KiB LOAD alignment')
    print(f'PASS Android ELF dependencies/hardening/alignment: {directory.name}')
