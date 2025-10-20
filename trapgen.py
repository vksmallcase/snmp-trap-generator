#!/usr/bin/env python3
"""
trap_generator.py
===================

Parse a directory of MIB files and emit a simple UDP line per discovered trap.
Now supports filtering to ONLY problem or ONLY clear traps via keyword
classification (configurable from CLI).

This is a lightweight simulator — it sends UTF-8 text lines, not real SNMP PDUs.
"""

from __future__ import annotations

import argparse
import os
import re
import socket
from pathlib import Path
from typing import List, Tuple

# -------------------------
# Parsing & discovery
# -------------------------

def discover_traps(mib_dir: Path) -> List[Tuple[str, str, List[str]]]:
    """
    Return list of (trap_name, oid_path, objects) discovered across .mib/.txt files.
    Supports NOTIFICATION-TYPE and TRAP-TYPE blocks with ::= { ... }.
    """
    traps: List[Tuple[str, str, List[str]]] = []
    for file_path in mib_dir.iterdir():
        if not file_path.is_file():
            continue
        if file_path.suffix.lower() not in ('.mib', '.txt'):
            continue
        try:
            with file_path.open('r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
        except Exception:
            continue

        i = 0
        while i < len(lines):
            line = lines[i].strip()
            m = re.match(r'^(\w+)\s+(NOTIFICATION-TYPE|TRAP-TYPE)\b', line)
            if m:
                trap_name = m.group(1)
                objects: List[str] = []
                oid_path: str = ''
                j = i + 1
                while j < len(lines):
                    l2 = lines[j].strip()
                    obj_match = re.match(r'^OBJECTS\s*\{([^}]+)\}', l2)
                    if obj_match:
                        objs = [o.strip() for o in obj_match.group(1).split(',') if o.strip()]
                        objects.extend(objs)
                    oid_match = re.match(r'^::=\s*\{([^}]+)\}', l2)
                    if oid_match:
                        oid_path = oid_match.group(1).strip()
                        break
                    j += 1
                if oid_path:
                    traps.append((trap_name, oid_path, objects))
                i = j
            i += 1
    return traps

# -------------------------
# Classification
# -------------------------

DEFAULT_PROBLEM_KEYWORDS = [
    'down','fail','failure','error','alarm','critical','major','minor',
    'degraded','lost','unreachable','problem','fault'
]
DEFAULT_CLEAR_KEYWORDS = [
    'clear','cleared','resume','restored','restore','up','ok','normal',
    'recover','recovered'
]

def make_classifier(problem_kw: List[str], clear_kw: List[str]):
    p_kw = [k.lower() for k in problem_kw]
    c_kw = [k.lower() for k in clear_kw]

    def classify(trap_name: str, oid_path: str) -> str:
        name_l = trap_name.lower()
        path_l = oid_path.lower()
        # Clear has priority if both appear (e.g., "clearedError")
        if any(k in name_l or k in path_l for k in c_kw):
            return 'clear'
        if any(k in name_l or k in path_l for k in p_kw):
            return 'problem'
        return 'unknown'
    return classify

# -------------------------
# Sending
# -------------------------

def parse_target(target: str) -> Tuple[str, int]:
    if ':' in target:
        host, port_str = target.rsplit(':', 1)
        port = int(port_str)
    else:
        host, port = target, 1620
    return host, port

def send_trap(sock: socket.socket, target: Tuple[str,int], payload: str) -> None:
    sock.sendto(payload.encode('utf-8'), target)

# -------------------------
# Main
# -------------------------

def main():
    parser = argparse.ArgumentParser(description="Generate simplistic SNMP traps from MIB files")
    parser.add_argument('--mib-dir', required=True, help='Directory containing MIB files (.mib/.txt)')
    parser.add_argument('--target', default='127.0.0.1:1620', help='Destination host:port (default 127.0.0.1:1620)')
    parser.add_argument('--version', default='2c', choices=['1', '2c', '3'], help='SNMP version label to embed (1, 2c, 3)')
    parser.add_argument('--community', default='public', help='Community for v1/v2c (default "public")')
    parser.add_argument('--user', help='SNMPv3 user (label only)')
    parser.add_argument('--auth-proto', choices=['md5','sha'], default='sha', help='SNMPv3 auth proto (label only)')
    parser.add_argument('--auth-pass', help='SNMPv3 auth pass (label only)')
    parser.add_argument('--dry-run', action='store_true', help='Print instead of send')

    # NEW: filtering options
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--only-problem', action='store_true', help='Send only problem/raise traps')
    group.add_argument('--only-clear', action='store_true', help='Send only clear/restore traps')

    parser.add_argument('--problem-keywords', help='Comma-separated overrides for problem keywords')
    parser.add_argument('--clear-keywords', help='Comma-separated overrides for clear keywords')

    args = parser.parse_args()

    mib_dir = Path(args.mib_dir)
    if not mib_dir.is_dir():
        raise SystemExit(f"Error: MIB directory {mib_dir} does not exist or is not a directory")

    traps = discover_traps(mib_dir)
    if not traps:
        print(f"No traps discovered in {mib_dir}")
        return

    # Build classifier
    pkw = [s.strip() for s in args.problem_keywords.split(',')] if args.problem_keywords else DEFAULT_PROBLEM_KEYWORDS
    ckw = [s.strip() for s in args.clear_keywords.split(',')] if args.clear_keywords else DEFAULT_CLEAR_KEYWORDS
    classify = make_classifier(pkw, ckw)

    # Build version “extras” field
    if args.version in ('1','2c'):
        extras_base = f"community={args.community}"
    else:
        extras_base = f"user={args.user or ''};auth_proto={args.auth_proto};auth_pass={args.auth_pass or ''}"

    # Filter by class if requested
    if args.only_problem or args.only_clear:
        filtered = []
        for trap_name, oid_path, objects in traps:
            cls = classify(trap_name, oid_path)
            if args.only_problem and cls == 'problem':
                filtered.append((trap_name, oid_path, objects))
            elif args.only_clear and cls == 'clear':
                filtered.append((trap_name, oid_path, objects))
        traps = filtered
        if not traps:
            print("No traps matched the requested classification filter")
            return

    host, port = parse_target(args.target)
    sock = None if args.dry_run else socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    for trap_name, oid_path, objects in traps:
        objects_field = ','.join(objects)
        payload = '|'.join([args.version, trap_name, oid_path, objects_field, extras_base])
        if args.dry_run:
            print(f"DRY-RUN: {payload}")
        else:
            send_trap(sock, (host, port), payload)
            print(f"Sent: {payload}")

    if sock:
        sock.close()

if __name__ == '__main__':
    main()

