#!/usr/bin/python3 -I
"""Report a process that read a watched file and then opened a connection.

Once per program, file, destination, origin (parent processes) and day. Files that go to the
same destination share a finding, which names the first and counts the rest. Matches by pid,
so a secret handed to another process (`cat key | curl ...`) is not linked. Keeps recent events in
$SPICEALERT_STATE_DIR/recent.json, because the two halves may arrive in different runs.
"""

import ipaddress
import json
import os
import sys
import time
from bisect import bisect_left, bisect_right
from operator import itemgetter
from pathlib import Path
from typing import Any

WINDOW = 300  # seconds from the read to the connection
SLACK = 5  # the file engine may log a read this much later than it happened

path = Path(os.environ["SPICEALERT_STATE_DIR"]) / "recent.json"
now = time.time()
today = time.strftime("%Y-%m-%d")
state = json.loads(path.read_text()) if path.exists() else {}
# "program, destination, origin" -> files
alerted = state.get("alerted", {}) if state.get("day") == today else {}
reported: dict[str, set[str]] = {k: set(v) for k, v in alerted.items()}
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

by_pid: dict[int, dict[tuple[str, ...], list[dict[str, Any]]]] = {}
for r in sorted(reads, key=itemgetter("time")):
    origin = (r["program"], *r.get("parents", []))
    by_pid.setdefault(r["pid"], {}).setdefault(origin, []).append(r)

# One finding per destination and run, for all files not yet reported for that destination.
findings: dict[str, tuple[dict[str, Any], dict[str, Any], list[str]]] = {}
for c in {tuple(c.values()): c for c in conns}.values():  # a burst repeats itself
    for origin, rs in by_pid.get(c["pid"], {}).items():
        first = bisect_left(rs, c["time"] - WINDOW, key=itemgetter("time"))
        last = bisect_right(rs, c["time"] + SLACK, key=itemgetter("time"))
        key = "\0".join((c["program"], c["dest"], *origin))
        known = reported.setdefault(key, set())
        new = [p for p in dict.fromkeys(r["path"] for r in rs[first:last]) if p not in known]
        if new:
            known.update(new)
            findings.setdefault(key, (rs[first], c, []))[2].extend(new)

for r, c, files in findings.values():
    more = f" and {len(files) - 1} more" if len(files) > 1 else ""
    # The same pid with another program: the reader replaced itself (exec).
    via = f" as {c['program']}" if c["process"] != r["process"] else ""
    what = f"{r['program']} (uid {r['uid']}, pid {r['pid']}) read {files[0]}{more}"
    parents = r.get("parents")
    started = f", started by {' <- '.join(parents)}" if parents else ""
    print(f"critical\t{what} and then connected to {c['dest']}{via}{started}")

state = {
    "day": today,
    "alerted": {k: sorted(v) for k, v in reported.items() if v},
    "reads": [r for r in reads if r["time"] >= now - WINDOW],
    "conns": [c for c in conns if c["time"] >= now - SLACK],
}
path.write_text(json.dumps(state))
