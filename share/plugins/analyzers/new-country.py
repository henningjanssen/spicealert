#!/usr/bin/python3 -I
"""Warn the first time a program talks to a country it never talked to before.

Needs `geoiplookup` (Ubuntu: geoip-bin geoip-database, Fedora: GeoIP); offline lookups only.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

if not shutil.which("geoiplookup"):
    print("geoiplookup missing: install geoip-bin geoip-database (Fedora: GeoIP)", file=sys.stderr)
    sys.exit(0)

state = Path(os.environ["SPICEALERT_STATE_DIR"]) / "seen.json"
seen: dict[str, list[str]] = json.loads(state.read_text()) if state.exists() else {}


def country(ip: str) -> str | None:
    out = subprocess.run(["geoiplookup", ip], capture_output=True, text=True, check=False).stdout
    # "GeoIP Country Edition: DE, Germany"
    code = out.partition(": ")[2].split(",")[0].strip()
    return code if len(code) == 2 else None


for line in sys.stdin:
    e = json.loads(line)
    if e.get("kind") != "net":
        continue
    who = f"{e['program']} in {e['container']}" if e.get("container") else e["program"]
    cc = country(e["dst_ip"]) if e["action"] == "allow" else None
    if cc and cc not in seen.setdefault(who, []):
        first = not seen[who]
        seen[who].append(cc)
        if not first:  # the first country of a program is its baseline, not news
            dest = e["dst_host"] or e["dst_ip"]
            print(f"warning\t{who} contacted {dest} in a new country: {cc}")

state.write_text(json.dumps(seen))
