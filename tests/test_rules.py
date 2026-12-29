from __future__ import annotations

import ctypes
import json
import os
import re

from conftest import write

from spicealert import config, rules
from spicealert.env import Paths

FIREFOX = [
    "/usr/lib/firefox/firefox",
    "/usr/lib64/firefox/firefox",
    "/snap/firefox/4848/usr/lib/firefox/firefox",
]


def test_firefox_preset_matches_packages_only(paths: Paths) -> None:
    rx = re.compile(config.load_preset(config.presets(paths)["firefox"]).regex)
    assert all(rx.match(p) for p in FIREFOX)
    for other in (
        "/usr/bin/curl",
        "/snap/firefox/x/usr/lib/firefox/firefox",
        "/usr/lib/firefox/firefox-evil",
    ):
        assert not rx.match(other)


def test_program_presets(paths: Paths) -> None:
    for name, programs in {
        "chrony": ["/usr/sbin/chronyd", "/usr/bin/chronyd"],
        "chromium": [
            "/snap/chromium/3300/usr/lib/chromium-browser/chrome",
            "/usr/lib64/chromium-browser/chromium-browser",
            "/usr/lib/chromium/chromium",
        ],
        "pacman": ["/usr/bin/pacman"],
        "dnf": ["/usr/bin/dnf5", "/usr/bin/dnf5daemon-server"],
        "falco": ["/usr/bin/falco", "/usr/bin/falcoctl"],
    }.items():
        rx = re.compile(config.load_preset(config.presets(paths)[name]).regex)
        assert all(rx.match(p) for p in programs)
        assert not rx.match(programs[0] + "x")


def test_all_presets_compile(paths: Paths) -> None:
    for path in config.presets(paths).values():
        re.compile(config.load_preset(path).regex)


def test_system_rules_shape(paths: Paths) -> None:
    cfg = config.Config(exclude=["firefox", "/usr/bin/curl"])
    by_name = {r["name"]: r for r in rules.system_rules(cfg, paths)}
    ff = by_name["spicealert-allow-firefox"]
    assert ff["action"] == "allow" and ff["duration"] == "always" and not ff["precedence"]
    assert ff["operator"]["type"] == "regexp" and ff["operator"]["operand"] == "process.path"
    curl = by_name["spicealert-allow-usr-bin-curl"]
    assert curl["operator"] == {
        "type": "simple",
        "operand": "process.path",
        "data": "/usr/bin/curl",
        "sensitive": False,
        "list": [],
    }
    deny = by_name["spicealert-deny-blocklist-domains"]
    assert deny["action"] == "deny" and deny["precedence"]
    assert deny["operator"]["type"] == "lists"
    assert deny["operator"]["operand"] == "lists.domains"
    assert deny["operator"]["data"] == str(paths.lists_dir / "domains")
    assert {"spicealert-deny-blocklist-ips", "spicealert-deny-blocklist-nets"} <= set(by_name)


def test_user_rules_are_uid_scoped(paths: Paths) -> None:
    cfg = config.Config(user_exclude=["firefox"])
    (rule,) = rules.user_rules(cfg, paths, 1001)
    assert rule["name"] == "spicealert-u1001-allow-firefox"
    op = rule["operator"]
    assert op["type"] == "list" and op["operand"] == "list" and op["data"] == ""
    assert [o["operand"] for o in op["list"]] == ["process.path", "user.id"]
    assert op["list"][1]["data"] == "1001"


def test_sync_scopes_and_foreign_rules(paths: Paths) -> None:
    d = paths.rules_dir
    foreign = write(d / "allow-always-mine.json", "{}")
    user_rule = write(d / "spicealert-u1000-allow-x.json", "{}")
    stale = write(d / "spicealert-allow-old.json", "{}")
    cfg = config.Config(exclude=["firefox"])
    written, removed = rules.sync(d, rules.system_rules(cfg, paths), "system")
    assert "spicealert-allow-firefox" in written
    assert removed == ["spicealert-allow-old"]
    assert foreign.exists() and user_rule.exists() and not stale.exists()
    # second run: nothing changes, files are not rewritten
    mtime = (d / "spicealert-allow-firefox.json").stat().st_mtime_ns
    assert rules.sync(d, rules.system_rules(cfg, paths), "system") == ([], [])
    assert (d / "spicealert-allow-firefox.json").stat().st_mtime_ns == mtime
    # user scope only touches its own uid
    _, removed = rules.sync(d, [], "u1000")
    assert removed == ["spicealert-u1000-allow-x"]
    assert (d / "spicealert-allow-firefox.json").exists()
    assert json.loads((d / "spicealert-allow-firefox.json").read_text())["enabled"] is True
    assert not list(d.glob(".*"))  # no temp files left


def test_only_passive_mode_allows_everything(paths: Paths) -> None:
    def rule(mode: str) -> list[rules.Rule]:
        all_rules = rules.system_rules(config.Config(mode=mode), paths)
        return [r for r in all_rules if r["operator"]["operand"] == "true"]

    assert rule("popup") == rule("strict") == []
    (allow_all,) = rule("passive")
    assert allow_all["action"] == "allow"
    assert allow_all["precedence"] is False  # or it would beat the blocklist denies


def test_sync_triggers_the_daemons_live_reload(paths: Paths) -> None:
    # OpenSnitch reloads a rule only on a write (IN_MODIFY) to the .json file itself.
    paths.rules_dir.mkdir(parents=True, exist_ok=True)
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.inotify_init1(os.O_NONBLOCK)
    assert fd >= 0
    try:
        in_modify = 0x2
        assert libc.inotify_add_watch(fd, os.fsencode(paths.rules_dir), in_modify) >= 0
        cfg = config.Config(exclude=["firefox"])
        rules.sync(paths.rules_dir, rules.system_rules(cfg, paths), "system")
        assert b"spicealert-allow-firefox.json" in os.read(fd, 65536)
    finally:
        os.close(fd)


def test_narrowed_exclusion_rule(paths: Paths) -> None:
    item = {"program": "firefox", "hosts": ["*.mozilla.org", "example.com"], "ports": [443, 80]}
    rule = rules.exclusion_rule(item, paths, uid=1000)
    assert re.fullmatch(r"spicealert-u1000-allow-firefox-[0-9a-f]{8}", rule["name"])
    op = rule["operator"]
    assert op["type"] == "list"
    assert [o["operand"] for o in op["list"]] == [
        "process.path",
        "dest.host",
        "dest.port",
        "user.id",
    ]
    host_rx = re.compile(op["list"][1]["data"])
    for ok in ("mozilla.org", "addons.mozilla.org", "a.b.mozilla.org", "example.com"):
        assert host_rx.match(ok), ok
    for bad in ("evilmozilla.org", "mozilla.org.evil", "www.example.com", "example.co"):
        assert not host_rx.match(bad), bad
    port_rx = re.compile(op["list"][2]["data"])
    assert port_rx.match("443") and port_rx.match("80") and not port_rx.match("4433")
    other = rules.exclusion_rule({**item, "ports": [22]}, paths)
    assert other["name"] != rule["name"].replace("u1000-", "")  # entries don't collide
    assert "ports 22" in other["description"]
