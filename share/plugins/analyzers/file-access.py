#!/usr/bin/python3 -I
"""Report watched-file access from Falco or Tetragon, once per program, file, origin and day.

The origin is the chain of parent processes: a script running `cat` on a key is reported
even after you did the same in a terminal.

Remembers what it reported today in $SPICEALERT_STATE_DIR/seen.json.
"""

import json
import os
import sys
import time
from pathlib import Path

state = Path(os.environ["SPICEALERT_STATE_DIR"]) / "seen.json"
today = time.strftime("%Y-%m-%d")
seen = json.loads(state.read_text()) if state.exists() else {}
keys: set[str] = set(seen.get("keys", [])) if seen.get("day") == today else set()

for line in sys.stdin:
    e = json.loads(line)
    if e.get("kind") != "file":
        continue
    key = "\0".join((e["program"], e["path"], e["access"], e["rule"], *e.get("parents", [])))
    if key in keys:
        continue
    keys.add(key)
    verb = {"denied": "was denied access to", "open": "opened"}.get(e["access"], "read")
    what = e["path"] or e.get("output") or "a watched file"
    pid = f", pid {e['pid']}" if e["pid"] > 0 else ""
    origin = f", started by {' <- '.join(e['parents'])}" if e.get("parents") else ""
    who = f"{e['program']} (uid {e['uid']}{pid})"
    print(f"{e['severity']}\t{who} {verb} {what} [{e['rule']}]{origin}")

state.write_text(json.dumps({"day": today, "keys": sorted(keys)}))
