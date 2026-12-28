from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from spicealert import journal

# Format of daemon/log/formats/csv.go (opensnitch 1.6): connection fields, action, rule.
LINE = (
    "192.168.1.5,51234,93.184.215.14,example.org,443,tcp,4242,1000,"
    "/usr/bin/curl,[curl -s https://example.org/a,b],/home/me,allow,spicealert-allow-curl"
)


def test_parse_csv_full_line() -> None:
    e = journal.parse_csv(LINE)
    assert e == {
        "kind": "net",
        "src_ip": "192.168.1.5",
        "src_port": 51234,
        "dst_ip": "93.184.215.14",
        "dst_host": "example.org",
        "dst_port": 443,
        "protocol": "tcp",
        "pid": 4242,
        "uid": 1000,
        "process": "/usr/bin/curl",
        "args": "curl -s https://example.org/a,b",
        "cwd": "/home/me",
        "action": "allow",
        "rule": "spicealert-allow-curl",
    }


def test_parse_csv_without_rule_and_host() -> None:
    e = journal.parse_csv("10.0.0.2,1,1.1.1.1,,53,udp,1,0,/usr/bin/dig,[],/,deny,")
    assert e is not None
    assert e["dst_host"] == "" and e["rule"] == "" and e["action"] == "deny"
    assert e["process"] == "/usr/bin/dig" and e["args"] == ""


def test_parse_csv_default_action() -> None:
    line = LINE.replace("allow,spicealert-allow-curl", "<nil>,<nil>")  # no rule matched
    e = journal.parse_csv(line)
    assert e is not None and (e["action"], e["rule"]) == ("allow", "")
    e = journal.parse_csv(line, default_action="deny")
    assert e is not None and e["action"] == "deny"


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "hello",
        "a,b,c,d,e,f,g,h,i,j,k",
        LINE.replace(",443,", ",x,"),
        LINE.replace(",allow,", ",maybe,"),
    ],
)
def test_parse_csv_rejects_garbage(bad: str) -> None:
    assert journal.parse_csv(bad) is None


def test_read_new_uses_cursor_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    entries = [
        {
            "MESSAGE": LINE,
            "SYSLOG_IDENTIFIER": "opensnitch",
            "__REALTIME_TIMESTAMP": "1700000000000000",
        },
        {"MESSAGE": [1, 2, 3], "SYSLOG_IDENTIFIER": "opensnitch"},
        {"MESSAGE": "junk", "SYSLOG_IDENTIFIER": "opensnitch"},
        {"MESSAGE": LINE, "SYSLOG_IDENTIFIER": "other"},
    ]

    def fake_run(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        out = "\n".join(json.dumps(e) for e in entries) + "\nnot json\n-- cursor: s=abc\n"
        return subprocess.CompletedProcess(cmd, 0, out, "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    cursor = tmp_path / "state" / "journal.cursor"
    events = list(journal.read_new(cursor))
    assert len(events) == 1 and events[0]["time"] == 1_700_000_000
    assert "--show-cursor" in calls[0] and "SYSLOG_IDENTIFIER=opensnitch" in calls[0]
    assert any(c.startswith("--since=") for c in calls[0])
    assert not any(c.startswith("--cursor-file=") for c in calls[0])  # systemd 259 rejects both
    assert cursor.read_text() == "s=abc\n"
    list(journal.read_new(cursor))
    assert f"--cursor-file={cursor}" in calls[1]
    assert not any(c.startswith("--since=") for c in calls[1])
