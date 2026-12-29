from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from conftest import REPO, write

from spicealert import plugins

HOSTS = """# comment
0.0.0.0 evil.example.com
127.0.0.1\tbad.example.net  # trailing comment
127.0.0.1 localhost
0.0.0.0 0.0.0.0
plain.example.org
*.wild.example.io
UPPER.Example.COM.
185.220.101.1
10.0.0.1
1.10.16.0/20 ; SBL256894
192.168.0.0/16
not a domain
-bad-.example.com
"""


def test_clean_classifies_and_filters() -> None:
    lists = plugins.clean(HOSTS.splitlines())
    assert lists.domains == {
        "evil.example.com",
        "bad.example.net",
        "plain.example.org",
        "wild.example.io",
        "upper.example.com",
    }
    assert lists.ips == {"185.220.101.1"}  # private 10.0.0.1 dropped
    assert lists.nets == {"1.10.16.0/20"}  # private 192.168.0.0/16 dropped


def test_write_lists_hosts_format_and_stale_removal(tmp_path: Path) -> None:
    lists = plugins.clean(["evil.example.com", "185.220.101.1"])
    counts = plugins.write_lists(tmp_path, "src", lists)
    assert counts == {"domains": 1, "ips": 1, "nets": 0}
    assert (tmp_path / "domains" / "src.txt").read_text() == "0.0.0.0 evil.example.com\n"
    assert not (tmp_path / "nets" / "src.txt").exists()
    plugins.write_lists(tmp_path, "old", lists)
    plugins.remove_stale_lists(tmp_path, ["src"])
    assert not (tmp_path / "ips" / "old.txt").exists()
    assert (tmp_path / "ips" / "src.txt").exists()


def _plugin(tmp_path: Path, body: str) -> Path:
    p = write(tmp_path / "plugins" / "demo.sh", f"#!/bin/sh\n{body}\n")
    p.chmod(0o755)
    return p


def test_run_ok_gets_stdin_and_state(tmp_path: Path) -> None:
    p = _plugin(tmp_path, 'cat; echo "state=$SPICEALERT_STATE_DIR"')
    r = plugins.run(p, tmp_path / "state", stdin="hello\n")
    assert r.ok and r.stdout.startswith("hello\n")
    assert f"state={tmp_path / 'state' / 'plugins' / 'demo'}" in r.stdout


def test_run_failure_and_timeout(tmp_path: Path) -> None:
    r = plugins.run(_plugin(tmp_path, "echo oops >&2; exit 3"), tmp_path)
    assert not r.ok and "exit 3" in r.error and "oops" in r.error
    r = plugins.run(_plugin(tmp_path, "sleep 5"), tmp_path, timeout=1)
    assert not r.ok and "timed out" in r.error


def test_parse_findings() -> None:
    out = "critical\tbad thing\nnoise\nwarning\t\nbogus\tx\ninfo\tfyi\n"
    found = plugins.parse_findings("p", out)
    assert [(f.severity, f.message) for f in found] == [("critical", "bad thing"), ("info", "fyi")]


def _analyzer(name: str, events: list[dict[str, object]], state: Path) -> str:
    script = REPO / "share" / "plugins" / "analyzers" / name
    r = subprocess.run(
        [sys.executable, "-I", str(script)],
        input=plugins.events_jsonl(events),
        capture_output=True,
        text=True,
        check=True,
        env={"SPICEALERT_STATE_DIR": str(state)},
    )
    return r.stdout


EVENT = {
    "kind": "net",
    "process": "/usr/bin/curl",
    "dst_host": "evil.example.com",
    "dst_ip": "1.2.3.4",
    "dst_port": 443,
    "action": "deny",
    "rule": "spicealert-deny-blocklist-domains",
}


def test_blocklist_hits_analyzer(tmp_path: Path) -> None:
    allowed = {**EVENT, "action": "allow", "rule": "x"}
    out = _analyzer("blocklist-hits.py", [EVENT, EVENT, allowed], tmp_path)
    assert out == (
        "critical\tblocked /usr/bin/curl -> evil.example.com (2x): destination is on a blocklist\n"
    )


@pytest.mark.parametrize(
    ("ip", "port"),
    [
        ("127.0.0.1", 22922),
        ("::1", 9000),
        ("ff02::fb", 5353),
        ("192.168.1.1", 67),
        ("192.168.121.236", 68),
        ("192.168.49.18", 631),
    ],
)
def test_rare_port_ignores_ordinary_traffic(tmp_path: Path, ip: str, port: int) -> None:
    ev = {**EVENT, "action": "allow", "dst_ip": ip, "dst_port": port}
    assert _analyzer("rare-port.py", [ev], tmp_path) == ""


def test_rare_port_analyzer_reports_once(tmp_path: Path) -> None:
    ev = {**EVENT, "action": "allow", "dst_port": 6667}
    assert "uncommon port" in _analyzer("rare-port.py", [ev, ev], tmp_path)
    assert _analyzer("rare-port.py", [ev], tmp_path) == ""
    assert json.loads((tmp_path / "seen.json").read_text()) == ["/usr/bin/curl:6667"]


def test_secret_then_connect_analyzer(tmp_path: Path) -> None:
    script = "secret-then-connect.py"
    now = int(time.time())
    read = {
        "kind": "file",
        "time": now,
        "pid": 42,
        "uid": 1000,
        "process": "/usr/bin/python3.14",
        "path": "/home/me/.ssh/id_ed25519",
        "access": "read",
        "rule": "spicealert-ssh-keys",
        "parents": ["/usr/bin/bash", "/snap/code/285/usr/share/code/code"],
    }
    conn = {**EVENT, "action": "allow", "time": now + 1, "pid": 42, "process": read["process"]}
    # the connection arrives in a later run than the read, and is reported once
    assert _analyzer(script, [read], tmp_path) == ""
    out = _analyzer(script, [conn, conn], tmp_path)
    assert out == (
        "critical\t/usr/bin/python3.14 (uid 1000, pid 42) read /home/me/.ssh/id_ed25519 "
        "and then connected to evil.example.com, "
        "started by /usr/bin/bash <- /snap/code/285/usr/share/code/code\n"
    )
    assert _analyzer(script, [conn], tmp_path) == ""
    out = _analyzer(script, [{**read, "parents": ["/usr/bin/zsh"]}, conn], tmp_path)
    assert out.endswith("started by /usr/bin/zsh\n") and out.count("\n") == 1
    # a read logged just after the connection, one run later; the reader exec'd curl
    late = {**conn, "pid": 43, "process": "/usr/bin/curl", "time": now}
    assert _analyzer(script, [late], tmp_path) == ""
    out = _analyzer(script, [{**read, "pid": 43}], tmp_path)
    assert "connected to evil.example.com as /usr/bin/curl, started by" in out


def test_secret_then_connect_groups_files(tmp_path: Path) -> None:
    script = "secret-then-connect.py"
    now = int(time.time())
    base = {"time": now, "pid": 42, "uid": 1000, "process": "/usr/bin/node"}
    file = {**base, "kind": "file", "access": "read", "rule": "spicealert-ssh-keys"}
    reads = [{**file, "path": f"/k{i}"} for i in range(300)]
    conns = [{**EVENT, **base, "action": "allow", "dst_host": f"h{i}.example"} for i in range(50)]
    out = _analyzer(script, [*reads, *reads, *conns, *conns], tmp_path).splitlines()
    assert len(out) == 50  # one per destination, not one per file and destination
    assert "read /k0 and 299 more and then connected to h0.example" in out[0]
    # later that day: known files stay quiet, a new one is reported by name
    assert _analyzer(script, [*reads, *conns], tmp_path) == ""
    out = _analyzer(script, [{**file, "path": "/new"}, conns[0]], tmp_path).splitlines()
    assert len(out) == 50  # the other connections were only moments ago, so they match too
    assert all("read /new and then connected to" in line for line in out)


@pytest.mark.parametrize(
    ("read", "conn"),
    [
        ({}, {"pid": 7}),  # another process
        ({}, {"dst_ip": "127.0.0.53"}),  # stays on this machine
        ({}, {"action": "deny"}),
        ({}, {"offset": 301}),  # too long after the read
        ({}, {"offset": -6}),  # before the read
        ({"access": "denied"}, {}),
        ({"rule": "Read sensitive file untrusted"}, {}),  # not a file the user watches
        ({"pid": -1}, {"pid": -1}),  # unknown pids are not the same process
    ],
)
def test_secret_then_connect_ignores(
    tmp_path: Path, read: dict[str, Any], conn: dict[str, Any]
) -> None:
    now = int(time.time())
    base = {"time": now, "pid": 42, "uid": 1000, "process": "/usr/bin/node"}
    file = {"kind": "file", "path": "/x", "access": "read", "rule": "spicealert-ssh-keys"}
    net = {**EVENT, **base, "action": "allow", "time": now + conn.pop("offset", 0), **conn}
    assert _analyzer("secret-then-connect.py", [{**base, **file, **read}, net], tmp_path) == ""
