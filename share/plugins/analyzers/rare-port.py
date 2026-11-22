#!/usr/bin/python3 -I
"""Warn about allowed connections to uncommon remote ports (once per process/port).

Remembers what it reported in $SPICEALERT_STATE_DIR/seen.json.
"""

import json
import os
import sys
from pathlib import Path

COMMON = {22, 53, 80, 123, 443, 465, 587, 853, 993, 995, 5228, 8080, 8443}
state = Path(os.environ["SPICEALERT_STATE_DIR"]) / "seen.json"
seen: set[str] = set(json.loads(state.read_text())) if state.exists() else set()

for line in sys.stdin:
    e = json.loads(line)
    if e.get("kind") != "net":
        continue
    who = f"{e['process']} in {e['container']}" if e.get("container") else e["process"]
    key = f"{who}:{e['dst_port']}"
    if e["action"] == "allow" and e["dst_port"] not in COMMON and key not in seen:
        seen.add(key)
        dest = e["dst_host"] or e["dst_ip"]
        print(f"warning\t{who} connected to {dest}:{e['dst_port']} (uncommon port)")

state.write_text(json.dumps(sorted(seen)))
