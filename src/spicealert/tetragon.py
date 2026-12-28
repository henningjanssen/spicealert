"""Tetragon engine: TracingPolicies from watch.Rule, and Tetragon's JSON events.

spicealert owns these files (Tetragon loads policies at start, so a change restarts it):

  /etc/tetragon/tetragon.tp.d/spicealert-*.yaml    TracingPolicies (JSON, valid YAML)
  /etc/tetragon/tetragon.conf.d/export-allowlist   export only kprobe events

Events go to /var/log/tetragon/tetragon.log; spicealert-tetragon-events.service tails
that file into journald as SYSLOG_IDENTIFIER=tetragon-events (ADR 0015).

Limits of Tetragon 1.x selectors (pkg/selectors/kernel.go) that shape the policies:
at most 5 selectors per hook, one matchArgs per argument with at most 8 file values,
one matchBinaries per selector, postfixes up to 127 characters.
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from spicealert import program, watch
from spicealert.env import write_if_changed

IDENTIFIER = "tetragon-events"
SERVICE = "tetragon.service"
EVENTS_SERVICE = "spicealert-tetragon-events.service"
POLICY_DIR = Path("tetragon.tp.d")
ALLOWLIST = Path("tetragon.conf.d") / "export-allowlist"
ALLOWLIST_VALUE = '{"event_set":["PROCESS_KPROBE"]}\n'
HOOK = "security_file_open"  # once per open (security_file_permission fires per read)
MAX_SELECTORS = 5
MAX_FILE_VALUES = 8


def _chunks[T](values: Sequence[T], size: int) -> list[list[T]]:
    return [list(values[i : i + size]) for i in range(0, len(values), size)]


def _binaries(op: str, programs: watch.Programs) -> list[dict[str, Any]]:
    """One matchBinaries entry. Exact paths and prefixes can't be mixed in one selector,
    so a mix is matched as prefixes (shortcut: '/usr/bin/ssh' then also covers
    '/usr/bin/sshfs'; split such readers into their own narrowed exclusion if it matters)."""
    if not programs:
        return []
    if programs.prefixes:
        values = [*programs.exact, *programs.prefixes]
        return [{"operator": f"{op}Prefix" if op == "Not" else "Prefix", "values": values}]
    return [{"operator": "NotIn" if op == "Not" else "In", "values": list(programs.exact)}]


def selectors(rule: watch.Rule, *, override: bool) -> list[dict[str, Any]]:
    binaries = _binaries("", rule.only) if rule.only else _binaries("Not", rule.skip)
    actions: list[dict[str, Any]] = [{"action": "Post"}]
    if rule.block and override:
        actions = [{"action": "Override", "argError": -1}, {"action": "Post"}]  # EPERM
    out = []
    for op, values in (
        ("Equal", rule.files.exact),
        ("Prefix", rule.files.prefixes),
        ("Postfix", rule.files.suffixes),
    ):
        for chunk in _chunks(values, MAX_FILE_VALUES):
            sel: dict[str, Any] = {"matchArgs": [{"index": 0, "operator": op, "values": chunk}]}
            if binaries:
                sel["matchBinaries"] = binaries
            sel["matchActions"] = actions
            out.append(sel)
    return out


def policies(rules: list[watch.Rule], *, override: bool) -> dict[str, dict[str, Any]]:
    """Policy name -> TracingPolicy. A rule with more than 5 selectors gets several."""
    out: dict[str, dict[str, Any]] = {}
    for rule in rules:
        sels = selectors(rule, override=override)
        for i, chunk in enumerate(_chunks(range(len(sels)), MAX_SELECTORS)):
            name = f"spicealert-{rule.name}" + (f"-{i + 1}" if i else "")
            out[name] = {
                "apiVersion": "cilium.io/v1alpha1",
                "kind": "TracingPolicy",
                "metadata": {"name": name},
                "spec": {
                    "kprobes": [
                        {
                            "call": HOOK,
                            "syscall": False,
                            "args": [{"index": 0, "type": "file"}],
                            "message": f"spicealert {rule.name}: {rule.description}",
                            "tags": [
                                "spicealert",
                                rule.severity,
                                *(["block"] if rule.block else []),
                            ],
                            "selectors": [sels[j] for j in chunk],
                        }
                    ]
                },
            }
            if rule.block and override:
                # Tetragon refuses to start on an Override of a security_* hook otherwise.
                out[name]["spec"]["options"] = [{"name": "disable-kprobe-multi", "value": "1"}]
    return out


def sync(tetragon_etc: Path, rules: list[watch.Rule], *, override: bool) -> bool:
    """Write policies and the export allowlist, delete stale spicealert policies.
    True if anything changed (Tetragon then needs a restart)."""
    wanted = policies(rules, override=override)
    changed = write_if_changed(tetragon_etc / ALLOWLIST, ALLOWLIST_VALUE)
    pdir = tetragon_etc / POLICY_DIR
    for name, policy in wanted.items():
        changed |= write_if_changed(pdir / f"{name}.yaml", json.dumps(policy, indent=2) + "\n")
    for f in pdir.glob("spicealert-*.yaml"):
        if f.stem not in wanted:
            f.unlink()
            changed = True
    return changed


def remove(tetragon_etc: Path) -> bool:
    found = list((tetragon_etc / POLICY_DIR).glob("spicealert-*.yaml"))
    if (tetragon_etc / ALLOWLIST).exists():
        found.append(tetragon_etc / ALLOWLIST)
    for f in found:
        f.unlink()
    return bool(found)


def _systemctl(*args: str) -> bool:
    return subprocess.run(["systemctl", *args], check=False).returncode == 0


def active() -> bool:
    return _systemctl("is-active", "--quiet", SERVICE)


def restart() -> bool:
    return _systemctl("try-restart", SERVICE)


def events_service(enable: bool) -> None:
    """Start or stop the journald forwarder; touches nothing when already in that state."""
    if enable != _systemctl("is-enabled", "--quiet", EVENTS_SERVICE):
        _systemctl("enable" if enable else "disable", "--now", EVENTS_SERVICE)


def parse(message: str) -> dict[str, Any] | None:
    """A process_kprobe event of a spicealert policy -> spicealert file event."""
    try:
        event = json.loads(message)
    except ValueError:
        return None
    kp = event.get("process_kprobe") if isinstance(event, dict) else None
    if not isinstance(kp, dict):
        return None
    proc = kp.get("process") or {}
    args = kp.get("args") or [{}]
    tags = kp.get("tags") or []
    first = args[0] if isinstance(args[0], dict) else {}
    denied = kp.get("action") == "KPROBE_ACTION_OVERRIDE"

    def num(key: str) -> int:
        try:
            return int(proc.get(key, -1))
        except (TypeError, ValueError):
            return -1

    return {
        "kind": "file",
        "engine": "tetragon",
        "uid": num("uid"),
        "pid": num("pid"),
        "process": str(proc.get("binary", "")),
        "args": str(proc.get("arguments", "")),
        "cwd": str(proc.get("cwd", "")),
        # Tetragon adds "ancestors" (beyond the parent) only when configured to.
        "parents": [
            program.label(
                {"engine": "tetragon", "process": p["binary"], "args": p.get("arguments", "")}
            )
            for p in [kp.get("parent") or {}, *(kp.get("ancestors") or [])]
            if p.get("binary")
        ],
        "path": str((first.get("file_arg") or {}).get("path", "")),
        "access": "denied" if denied else "open",  # security_file_open: read or write
        "rule": str(kp.get("policy_name", "")),
        "severity": "critical"
        if denied
        else next((t for t in tags if t in watch.SEVERITIES), "warning"),
        "output": str(kp.get("message", "")),
    }
