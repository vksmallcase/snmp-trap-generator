#!/usr/bin/env python3
"""
trapgen.py — Generate SNMP traps from a directory of MIB files (Net-SNMP backend)

Fixes:
- Align OIDs with input MIBs by resolving per-trap notification OID and first OBJECT OID.
- SNMPv3 format (authNoPriv default, fixed engineID) exactly as requested:
  snmptrap -v 3 -e 0x80000d2f03005056ab2160 -u <user> -a <auth_proto> -A <auth_pass> -l authNoPriv \
           <host>:<port> '' <notification_oid> <object_oid> s "<value>"
- SNMPv1 removed. v2c kept (uses resolved notification OID).
- Keeps parsing, filters, and --dry-run.

Prereqs: net-snmp tools installed (snmptrap, snmptranslate)
"""

import argparse, os, re, shlex, subprocess
from pathlib import Path
from typing import List, Tuple, Optional, Dict

# -----------------------------
# MIB parsing (unchanged logic)
# -----------------------------

def _read_module_name(text: str) -> Optional[str]:
    m = re.search(r'^\s*([A-Za-z0-9\-_]+)\s+DEFINITIONS\s+::=\s+BEGIN', text, flags=re.M)
    return m.group(1) if m else None

def discover_traps(mib_dir: Path) -> List[Dict[str, object]]:
    """
    Discover NOTIFICATION-TYPE/TRAP-TYPE entries across MIB files.
    Returns dicts: {module, name, oid_path, objects}
    where oid_path typically looks like 'ParentNode <index>'.
    """
    traps: List[Dict[str, object]] = []
    for file_path in mib_dir.iterdir():
        if not file_path.is_file():
            continue
        if file_path.suffix.lower() not in ('.mib', '.txt', '.asn', '.asn1'):
            continue
        try:
            text = file_path.read_text(encoding='utf-8', errors='ignore')
        except Exception:
            continue
        module = _read_module_name(text) or file_path.stem
        lines = text.splitlines()

        i = 0
        while i < len(lines):
            line = lines[i].strip()
            m = re.match(r'^([A-Za-z0-9_-]+)\s+(NOTIFICATION-TYPE|TRAP-TYPE)\b', line)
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
                    traps.append({"module": module, "name": trap_name, "oid_path": oid_path, "objects": objects})
                i = j
            i += 1
    return traps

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
    def classify(trap: Dict[str, object]) -> str:
        name_l = str(trap["name"]).lower()
        path_l = str(trap["oid_path"]).lower()
        if any(k in name_l or k in path_l for k in c_kw): return 'clear'
        if any(k in name_l or k in path_l for k in p_kw): return 'problem'
        return 'unknown'
    return classify

# -----------------------------
# Net-SNMP helpers
# -----------------------------

def _run(cmd: list[str], env: dict[str, str]) -> tuple[int, str, str]:
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    out, err = p.communicate()
    return p.returncode, out.strip(), err.strip()

def _collect_all_mib_dirs(root: Path) -> List[str]:
    # Include all nested vendor dirs + common system paths
    dirs = [str(root)]
    for p, subdirs, _ in os.walk(root):
        for sd in subdirs:
            dirs.append(os.path.join(p, sd))
    for sys_dir in ("/usr/share/snmp/mibs", "/usr/local/share/snmp/mibs"):
        if os.path.isdir(sys_dir):
            dirs.append(sys_dir)
    return dirs

def _build_env_for_mibs(mib_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    current = env.get("MIBDIRS", "")
    all_dirs = _collect_all_mib_dirs(mib_dir)
    env["MIBDIRS"] = ":".join(filter(None, [current] + all_dirs))
    env["MIBS"] = env.get("MIBS", "")
    if "+ALL" not in env["MIBS"]:
        env["MIBS"] = (env["MIBS"] + ":+ALL").lstrip(":")
    return env

def _snmptranslate(symbol: str, env: dict[str, str]) -> Optional[str]:
    # Try symbol as-is; then try case flips; always numeric output
    for s in (symbol, symbol.upper(), symbol.lower()):
        rc, out, _ = _run(["snmptranslate", "-On", "-m", "+ALL", "-IR", s], env)
        if rc == 0 and out:
            return out.lstrip(".")
    return None

def _resolve_notification_oid(module: str, trap_name: str, oid_path: str, env: dict[str, str]) -> Optional[str]:
    # 1) Try MODULE::trap_name
    n = _snmptranslate(f"{module}::{trap_name}", env)
    if n: return n
    # 2) Try bare trap_name
    n = _snmptranslate(trap_name, env)
    if n: return n
    # 3) Try parent/index form from oid_path like 'ParentNode 7'
    parts = oid_path.split()
    if parts:
        parent, idx = parts[0], None
        if len(parts) >= 2:
            try: idx = int(parts[1])
            except Exception: idx = None
        base = _snmptranslate(f"{module}::{parent}", env) or _snmptranslate(parent, env)
        if base and idx is not None:
            return f"{base}.0.{idx}"
    return None

def _resolve_object_oid(module: str, objects: List[str], env: dict[str, str]) -> Optional[str]:
    # Resolve first OBJECTS symbol to numeric OID
    for obj in objects:
        oid = _snmptranslate(f"{module}::{obj}", env) or _snmptranslate(obj, env)
        if oid:
            return oid
    return None

# -----------------------------
# Command builders
# -----------------------------

FIXED_ENGINE_ID = "0x80000d2f03005056ab2160"

def _cmd_v2c(host: str, port: int, community: str, notif_oid: str) -> list[str]:
    # Standard v2c PDU ('' + sysUpTime.0 + snmpTrapOID.0)
    return [
        "snmptrap", "-v", "2c", "-c", community, f"{host}:{port}",
        "", notif_oid, "sysUpTime.0", "t", "300", "snmpTrapOID.0", "o", notif_oid
    ]

def _cmd_v3(host: str, port: int,
            user: str, auth_proto: str, auth_pass: str,
            notification_oid: str, object_oid: str, value: str) -> list[str]:
    # EXACT shape you tested, with authNoPriv default and fixed engine ID
    return [
        "snmptrap", "-v", "3",
        "-e", FIXED_ENGINE_ID,
        "-u", user,
        "-a", auth_proto,
        "-A", auth_pass,
        "-l", "authNoPriv",
        f"{host}:{port}",
        "",
        notification_oid,
        object_oid, "s", value
    ]

# -----------------------------
# Emission
# -----------------------------

def parse_target(target: str) -> Tuple[str, int]:
    if ":" in target:
        h, p = target.rsplit(":", 1)
        return h, int(p)
    return target, 1620

def send_trap_for_discovered(mib_dir: Path, target: Tuple[str,int],
                             version: str, community: str,
                             v3_user: Optional[str], v3_auth_proto: str,
                             v3_auth_pass: Optional[str],
                             fallback_value: str,
                             trap: Dict[str, object],
                             dry_run: bool) -> bool:
    env = _build_env_for_mibs(mib_dir)
    module = str(trap["module"])
    name = str(trap["name"])
    oid_path = str(trap["oid_path"])
    objects = list(trap["objects"])

    # Resolve OIDs from MIB
    notif_oid = _resolve_notification_oid(module, name, oid_path, env)
    if not notif_oid:
        print(f"[WARN] Could not resolve NOTIFICATION OID for '{name}' (module='{module}', oid_path='{oid_path}')")
        return False

    # Choose first resolvable OBJECT OID; if none, use snmpTrapOID.0 to stay valid
    obj_oid = _resolve_object_oid(module, objects, env) or _snmptranslate("SNMPv2-MIB::snmpTrapOID.0", env) or "1.3.6.1.6.3.1.1.4.1.0"

    host, port = target
    if version == "2c":
        cmd = _cmd_v2c(host, port, community, notif_oid)
    else:
        user = v3_user or "snmp3user"
        auth_proto = (v3_auth_proto or "MD5").upper()
        auth_pass = v3_auth_pass or "snmppassw"
        cmd = _cmd_v3(host, port, user, auth_proto, auth_pass, notif_oid, obj_oid, fallback_value)

    if dry_run:
        print("DRY-RUN:", " ".join(shlex.quote(c) for c in cmd))
        return True

    rc, _, err = _run(cmd, env)
    if rc != 0:
        print(f"[ERROR] snmptrap rc={rc} for '{name}'\n{err}")
        return False
    print(f"[OK] Sent {name} ({version}) -> {host}:{port}")
    return True

# -----------------------------
# Main
# -----------------------------

def main():
    parser = argparse.ArgumentParser(description="Generate SNMP traps from MIBs (Net-SNMP backend)")
    parser.add_argument('--mib-dir', required=True, help='Directory containing MIBs')
    parser.add_argument('--target', default='127.0.0.1:1620', help='host:port for trap receiver')
    parser.add_argument('--version', choices=['2c','3'], default='3')
    parser.add_argument('--community', default='public')
    parser.add_argument('--user', help='SNMPv3 username (default: snmp3user)')
    parser.add_argument('--auth-proto', choices=['md5','sha','MD5','SHA'], default='MD5')
    parser.add_argument('--auth-pass', help='SNMPv3 auth password (default: snmppassw)')
    parser.add_argument('--value', default='test', help='String value to send for the object OID')
    parser.add_argument('--dry-run', action='store_true')

    group = parser.add_mutually_exclusive_group()
    group.add_argument('--only-problem', action='store_true')
    group.add_argument('--only-clear', action='store_true')
    parser.add_argument('--problem-keywords')
    parser.add_argument('--clear-keywords')
    args = parser.parse_args()

    mib_dir = Path(args.mib_dir)
    if not mib_dir.is_dir():
        raise SystemExit(f"Error: {mib_dir} is not a directory")

    traps = discover_traps(mib_dir)
    if not traps:
        print("No traps discovered.")
        return

    pkw = [s.strip() for s in args.problem_keywords.split(',')] if args.problem_keywords else DEFAULT_PROBLEM_KEYWORDS
    ckw = [s.strip() for s in args.clear_keywords.split(',')] if args.clear_keywords else DEFAULT_CLEAR_KEYWORDS
    classify = make_classifier(pkw, ckw)

    if args.only_problem or args.only_clear:
        traps = [t for t in traps if
                 (args.only_problem and classify(t) == 'problem') or
                 (args.only_clear and classify(t) == 'clear')]
        if not traps:
            print("No traps matched filter.")
            return

    target = parse_target(args.target)
    sent = 0
    for t in traps:
        if send_trap_for_discovered(mib_dir, target, args.version, args.community,
                                    args.user, args.auth_proto, args.auth_pass,
                                    args.value, t, args.dry_run):
            sent += 1
    print(f"Done. {'Would send' if args.dry_run else 'Sent'} {sent} trap(s).")

if __name__ == '__main__':
    main()
