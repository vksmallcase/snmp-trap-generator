#!/usr/bin/env python3
"""
trap_generator.py
===================

This script parses a directory of SNMP MIB files to discover simple trap
definitions (defined using the `NOTIFICATION-TYPE` or `TRAP-TYPE` macros) and
emits a single UDP datagram for each discovered trap.  While this implementation
does not attempt to fully implement the SNMP protocol, it provides a light‑
weight and self‑contained way to exercise a trap receiver or validate MIB
contents without requiring external SNMP libraries.  It supports three nominal
versions of SNMP (v1, v2c and v3) by embedding version‑specific metadata in
the payload.  This allows consumers to differentiate between traps generated
under different security models, although no real SNMPv3 authentication or
privacy is performed.

Usage:
    python trap_generator.py --mib-dir ./mibs --target 127.0.0.1:1162 --version 2c

Command line arguments:
    --mib-dir <path>       Path to a directory containing one or more MIB files.
                           Files with the extensions `.mib` or `.txt` are
                           considered.  The script will discover trap definitions
                           in all files in this directory and send one trap per
                           definition.

    --target <host:port>    Destination for the UDP datagrams.  The port must
                            be greater than 1024 unless you have permission to
                            bind to a privileged port.  Defaults to
                            `127.0.0.1:1620` which can be used for local testing.

    --version <1|2c|3>     SNMP version to simulate.  The default is `2c`.  For
                           v2c you may optionally specify `--community <str>` to
                           change the community string; the default is `public`.
                           For v3 you must specify `--user <username>` and
                           optionally `--auth-proto` (md5, sha) and `--auth-pass`.
                           Authentication is simulated only by including these
                           values in the payload; no real USM processing is
                           performed.

    --dry-run             If specified, no network messages will be sent.  The
                           traps that would be sent are printed instead.

The message format
------------------

Each generated trap is a UTF‑8 encoded line of text with fields separated by
pipe characters (`|`).  The fields are:

    version    - The SNMP version requested on the command line (1, 2c, 3)
    trap_name  - The symbolic name of the trap from the MIB file
    oid_path   - The textual OID path extracted from the MIB (e.g.
                 "ciscoOspfTrapMIBNotifs 1")
    objects    - A comma separated list of object names referenced in the
                 `OBJECTS` clause of the trap definition (may be empty)
    extras     - Additional metadata such as community string or v3 user/auth

An example payload for an SNMPv2c trap might look like:

    2c|cospfIfConfigError|ciscoOspfTrapMIBNotifs 1|ospfRouterId,ospfIfIpAddress,...|community=public

This simple framing makes it easy for a receiving script to observe which
traps were emitted and verify that the parsing and selection logic is
working correctly.  A real SNMP implementation would use ASN.1/BER encoding
instead of a pipe‑separated string, but that is beyond the scope of this
exercise.

Limitations
-----------

* The parser is intentionally simplistic.  It searches for lines containing
  `NOTIFICATION-TYPE` or `TRAP-TYPE` and assumes that the symbol name
  appears at the beginning of the line.  It then scans subsequent lines
  for an `OBJECTS` clause and the line containing `::=`.  OID paths are
  extracted from the braces following the `::=` operator.  MIB constructs
  that deviate significantly from this pattern may not be recognised.

* No attempt is made to resolve module names to numerical OIDs.  The textual
  OID path (e.g. `ciscoOspfTrapMIBNotifs 1`) is used directly.

* SNMPv3 messages are simulated only.  The user name and authentication
  settings are included in the payload but no cryptographic processing is
  performed.
"""
from __future__ import annotations
import argparse
import os
import re
import socket
from pathlib import Path
from typing import List, Tuple


def discover_traps(mib_dir: Path) -> List[Tuple[str, str, List[str]]]:
    """Parse all MIB files in the given directory and return a list of
    discovered traps.

    Each entry in the returned list is a tuple of (trap_name, oid_path, objects)
    where:

        trap_name: the symbolic name of the trap
        oid_path:  textual OID path extracted after the `::=` operator
        objects:   list of object names referenced in the OBJECTS clause

    Only files with `.mib` or `.txt` extensions are processed.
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
            # Check for trap definitions.  We support both NOTIFICATION-TYPE
            # (SNMPv2) and TRAP-TYPE (SNMPv1) constructs.
            match = re.match(r'^(\w+)\s+(NOTIFICATION-TYPE|TRAP-TYPE)', line)
            if match:
                trap_name = match.group(1)
                objects: List[str] = []
                oid_path: str = ''
                j = i + 1
                # Scan forward until we find OBJECTS or the ::=
                while j < len(lines):
                    l2 = lines[j].strip()
                    # Capture object list
                    obj_match = re.match(r'^OBJECTS\s*\{([^}]+)\}', l2)
                    if obj_match:
                        # Split by comma and strip whitespace
                        objs = [o.strip() for o in obj_match.group(1).split(',') if o.strip()]
                        objects.extend(objs)
                    # Capture OID path after ::= { ... }
                    oid_match = re.match(r'^::=\s*\{([^}]+)\}', l2)
                    if oid_match:
                        oid_path = oid_match.group(1).strip()
                        break
                    j += 1
                if oid_path:
                    traps.append((trap_name, oid_path, objects))
                # Continue scanning from the current location
                i = j
            i += 1
    return traps


def parse_target(target: str) -> Tuple[str, int]:
    """Parse the target string of the form host:port and return a tuple."""
    if ':' in target:
        host, port_str = target.rsplit(':', 1)
        try:
            port = int(port_str)
        except ValueError:
            raise ValueError(f"Invalid port in target specification: {target}")
    else:
        host = target
        port = 1620
    return host, port


def send_trap(socket_obj: socket.socket, target: Tuple[str, int], payload: str) -> None:
    """Send a UTF‑8 encoded payload via UDP."""
    data = payload.encode('utf-8')
    socket_obj.sendto(data, target)


def main():
    parser = argparse.ArgumentParser(description="Generate simplistic SNMP traps from MIB files")
    parser.add_argument('--mib-dir', required=True, help='Directory containing MIB files')
    parser.add_argument('--target', default='127.0.0.1:1620', help='Destination host:port (default 127.0.0.1:1620)')
    parser.add_argument('--version', default='2c', choices=['1', '2c', '3'], help='SNMP version to simulate (1, 2c, or 3)')
    parser.add_argument('--community', default='public', help='Community string for SNMPv1/v2c (default "public")')
    parser.add_argument('--user', help='User name for SNMPv3')
    parser.add_argument('--auth-proto', choices=['md5', 'sha'], default='sha', help='Auth protocol for SNMPv3 (default sha)')
    parser.add_argument('--auth-pass', help='Auth password for SNMPv3')
    parser.add_argument('--dry-run', action='store_true', help='Do not send traps, just print them')
    args = parser.parse_args()

    mib_dir = Path(args.mib_dir)
    if not mib_dir.is_dir():
        raise SystemExit(f"Error: MIB directory {mib_dir} does not exist or is not a directory")

    traps = discover_traps(mib_dir)
    if not traps:
        print(f"No traps discovered in {mib_dir}")
        return

    host, port = parse_target(args.target)
    extras_base = ''
    version = args.version
    if version in ('1', '2c'):
        extras_base = f"community={args.community}"
    else:  # version == '3'
        user = args.user or ''
        auth_proto = args.auth_proto
        auth_pass = args.auth_pass or ''
        extras_base = f"user={user};auth_proto={auth_proto};auth_pass={auth_pass}"

    # Create UDP socket if not dry run
    udp_sock: socket.socket | None = None
    if not args.dry_run:
        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    for trap_name, oid_path, objects in traps:
        objects_field = ','.join(objects)
        payload_fields = [version, trap_name, oid_path, objects_field, extras_base]
        payload = '|'.join(payload_fields)
        if args.dry_run:
            print(f"DRY-RUN: would send: {payload}")
        else:
            send_trap(udp_sock, (host, port), payload)
            print(f"Sent: {payload}")

    if udp_sock is not None:
        udp_sock.close()


if __name__ == '__main__':
    main()
