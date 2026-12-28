"""Read OpenSnitch connection events from journald.

The daemon's syslog logger writes one CSV line per connection
(daemon/log/formats/csv.go, v1.6) followed by the action and the rule name:

  src_ip,src_port,dst_ip,dst_host,dst_port,proto,pid,uid,path,[args],cwd,action,rule

Both are "<nil>" when no rule matched and the daemon applied its default action.
Fields are not escaped, so we split the fixed head from the left, action and rule
from the right, and use the brackets around args to find path and cwd.
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from spicealert.env import write_if_changed

IDENTIFIER = "opensnitch"
CURSOR_PREFIX = "-- cursor: "  # last line of journalctl --show-cursor
HEAD = ("src_ip", "src_port", "dst_ip", "dst_host", "dst_port", "protocol", "pid", "uid")


def parse_csv(message: str, default_action: str = "allow") -> dict[str, Any] | None:
    parts = message.strip().split(",", len(HEAD))
    if len(parts) <= len(HEAD):
        return None
    event: dict[str, Any] = dict(zip(HEAD, parts, strict=False))
    tail = parts[-1].rsplit(",", 2)
    if len(tail) != 3:
        return None
    middle, event["action"], event["rule"] = tail
    if event["action"] == "<nil>":
        event["action"], event["rule"] = default_action, ""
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
    event["kind"] = "net"
    return event


Parser = Callable[[str], dict[str, Any] | None]


def read_new(
    cursor_file: Path, parsers: dict[str, Parser] | None = None, *, since: str = "-15min"
) -> Iterator[dict[str, Any]]:
    """Events logged after the saved cursor; journalctl then updates the cursor file itself.
    Without a cursor (first run) only events from `since` on are returned, and we save the
    cursor: systemd 259 rejects --since together with --cursor-file.

    `parsers` maps SYSLOG_IDENTIFIERs to message parsers (default: OpenSnitch's CSV);
    journalctl ORs repeated matches on the same field."""
    parsers = parsers or {IDENTIFIER: parse_csv}
    cursor_file.parent.mkdir(parents=True, exist_ok=True)
    first = not cursor_file.exists()
    # --all: without it, JSON output replaces messages over 4096 bytes with null
    cmd = ["journalctl", "--no-pager", "--all", "-o", "json"]
    cmd += [f"--since={since}", "--show-cursor"] if first else [f"--cursor-file={cursor_file}"]
    cmd += [f"SYSLOG_IDENTIFIER={ident}" for ident in parsers]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        if first and line.startswith(CURSOR_PREFIX):
            write_if_changed(cursor_file, line.removeprefix(CURSOR_PREFIX) + "\n")
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        msg = entry.get("MESSAGE")
        parse = parsers.get(entry.get("SYSLOG_IDENTIFIER", ""))
        if not isinstance(msg, str) or parse is None:  # non-UTF-8 messages are byte arrays
            continue
        event = parse(msg)
        if event:
            event["time"] = int(entry.get("__REALTIME_TIMESTAMP", 0)) // 1_000_000
            yield event
