#!/usr/bin/python3 -I
"""Warn about allowed connections to uncommon remote ports (once per process/port).
Loopback and multicast (e.g. mDNS) stay on this machine or network and are skipped.

Remembers what it reported in $SPICEALERT_STATE_DIR/seen.json.
"""

import ipaddress
import json
import os
import sys
from pathlib import Path

COMMON = {22, 53, 67, 68, 80, 123, 443, 465, 547, 587, 631, 853, 993, 995, 4460, 5228, 8080, 8443}
state = Path(os.environ["SPICEALERT_STATE_DIR"]) / "seen.json"
seen: set[str] = set(json.loads(state.read_text())) if state.exists() else set()

for line in sys.stdin:
    e = json.loads(line)
    if e.get("kind") != "net":
        continue
    ip = ipaddress.ip_address(e["dst_ip"])
    if ip.is_loopback or ip.is_multicast:
        continue
    who = f"{e['program']} in {e['container']}" if e.get("container") else e["program"]
    key = f"{who}:{e['dst_port']}"
    if e["action"] == "allow" and e["dst_port"] not in COMMON and key not in seen:
        seen.add(key)
        dest = e["dst_host"] or e["dst_ip"]
        print(f"warning\t{who} connected to {dest}:{e['dst_port']} (uncommon port)")

state.write_text(json.dumps(sorted(seen)))
