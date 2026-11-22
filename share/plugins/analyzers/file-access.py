#!/usr/bin/python3 -I
"""Report watched-file access from Falco or Tetragon, once per program, file and day.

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
    key = "\0".join((e["process"], e["path"], e["access"], e["rule"]))
    if key in keys:
        continue
    keys.add(key)
    verb = {"denied": "was denied access to", "open": "opened"}.get(e["access"], "read")
    what = e["path"] or e.get("output") or "a watched file"
    print(f"{e['severity']}\t{e['process'] or '?'} (uid {e['uid']}) {verb} {what} [{e['rule']}]")

state.write_text(json.dumps({"day": today, "keys": sorted(keys)}))
