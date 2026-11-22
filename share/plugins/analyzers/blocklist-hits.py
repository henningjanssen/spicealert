#!/usr/bin/python3 -I
"""Report connections denied by spicealert's blocklist rules.

Input: one JSON connection event per line on stdin. Output: severity<TAB>message.
"""

import json
import sys

hits: dict[tuple[str, str], int] = {}
for line in sys.stdin:
    e = json.loads(line)
    if e.get("kind") != "net":
        continue
    if e["action"] in ("deny", "reject") and e["rule"].startswith("spicealert-deny-blocklist"):
        who = f"{e['process']} in {e['container']}" if e.get("container") else e["process"]
        key = (who, e["dst_host"] or e["dst_ip"])
        hits[key] = hits.get(key, 0) + 1

for (process, dest), n in sorted(hits.items()):
    times = f" ({n}x)" if n > 1 else ""
    print(f"critical\tblocked {process} -> {dest}{times}: destination is on a blocklist")
