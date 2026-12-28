#!/usr/bin/python3 -I
"""Report a process that read a watched file and then opened a connection.

Once per program, file, destination, origin (parent processes) and day. Matches by pid,
so a secret handed to another process (`cat key | curl ...`) is not linked. Keeps recent events in
$SPICEALERT_STATE_DIR/recent.json, because the two halves may arrive in different runs.
"""

import ipaddress
import json
import os
import sys
import time
from pathlib import Path

WINDOW = 300  # seconds from the read to the connection
SLACK = 5  # the file engine may log a read this much later than it happened

path = Path(os.environ["SPICEALERT_STATE_DIR"]) / "recent.json"
now = time.time()
today = time.strftime("%Y-%m-%d")
state = json.loads(path.read_text()) if path.exists() else {}
reported: set[str] = set(state.get("reported", [])) if state.get("day") == today else set()
reads = state.get("reads", [])
conns = state.get("conns", [])

for line in sys.stdin:
    e = json.loads(line)
    if e["pid"] <= 0:
        continue
    if e["kind"] == "file" and e["rule"].startswith("spicealert-") and e["access"] != "denied":
        read = {k: e[k] for k in ("time", "pid", "uid", "process", "program", "path")}
        reads.append({**read, "parents": e.get("parents", [])})
    elif e["kind"] == "net" and e["action"] == "allow":
        ip = ipaddress.ip_address(e["dst_ip"])
        if not (ip.is_loopback or ip.is_multicast):
            dest = e["dst_host"] or e["dst_ip"]
            conns.append({**{k: e[k] for k in ("time", "pid", "process", "program")}, "dest": dest})

by_pid: dict[int, list[dict[str, str]]] = {}
for r in reads:
    by_pid.setdefault(r["pid"], []).append(r)
for c in conns:
    for r in by_pid.get(c["pid"], []):
        key = "\0".join((r["program"], r["path"], c["program"], c["dest"], *r.get("parents", [])))
        if key in reported or not -SLACK <= c["time"] - r["time"] <= WINDOW:
            continue
        reported.add(key)
        # The same pid with another program: the reader replaced itself (exec).
        via = f" as {c['program']}" if c["process"] != r["process"] else ""
        who = f"{r['program']} (uid {r['uid']}, pid {r['pid']})"
        parents = r.get("parents")
        origin = f", started by {' <- '.join(parents)}" if parents else ""
        print(f"critical\t{who} read {r['path']} and then connected to {c['dest']}{via}{origin}")

state = {
    "day": today,
    "reported": sorted(reported),
    "reads": [r for r in reads if r["time"] >= now - WINDOW],
    "conns": [c for c in conns if c["time"] >= now - SLACK],
}
path.write_text(json.dumps(state))
