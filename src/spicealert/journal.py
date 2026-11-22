"""Read OpenSnitch connection events from journald.

The daemon's syslog logger writes one CSV line per connection
(daemon/log/formats/csv.go, v1.6) followed by the action and the rule name:

  src_ip,src_port,dst_ip,dst_host,dst_port,proto,pid,uid,path,[args],cwd,action,rule

Fields are not escaped, so we split the fixed head from the left, action and rule
from the right, and use the brackets around args to find path and cwd.
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

IDENTIFIER = "opensnitch"
HEAD = ("src_ip", "src_port", "dst_ip", "dst_host", "dst_port", "protocol", "pid", "uid")


def parse_csv(message: str) -> dict[str, Any] | None:
    parts = message.strip().split(",", len(HEAD))
    if len(parts) <= len(HEAD):
        return None
    event: dict[str, Any] = dict(zip(HEAD, parts, strict=False))
    tail = parts[-1].rsplit(",", 2)
    if len(tail) != 3:
        return None
    middle, event["action"], event["rule"] = tail
    path, sep, rest = middle.partition(",[")
    if sep:
        args, _, cwd = rest.rpartition("],")
    else:
        path, _, cwd = middle.rpartition(",")
        args = ""
    event.update(process=path, args=args, cwd=cwd)
    try:
        for key in ("src_port", "dst_port", "pid", "uid"):
            event[key] = int(event[key])
    except ValueError:
        return None
    if event["action"] not in ("allow", "deny", "reject"):
        return None
    return event


def read_new(cursor_file: Path, *, since: str = "-15min") -> Iterator[dict[str, Any]]:
    """Events logged after the saved cursor; journalctl updates the cursor file itself.
    Without a cursor (first run) only events from `since` on are returned."""
    cursor_file.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        "journalctl",
        "--no-pager",
        "-o",
        "json",
        f"SYSLOG_IDENTIFIER={IDENTIFIER}",
        f"--cursor-file={cursor_file}",
    ]
    if not cursor_file.exists():
        cmd.append(f"--since={since}")
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        msg = entry.get("MESSAGE")
        if not isinstance(msg, str):  # journald stores non-UTF-8 messages as byte arrays
            continue
        event = parse_csv(msg)
        if event:
            event["time"] = int(entry.get("__REALTIME_TIMESTAMP", 0)) // 1_000_000
            yield event
