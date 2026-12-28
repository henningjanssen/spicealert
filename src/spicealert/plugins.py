"""Run source and analyzer plugins (see docs/plugins.md for the contract)."""

from __future__ import annotations

import ipaddress
import json
import os
import pwd
import re
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from spicealert import program
from spicealert.env import is_root

TIMEOUT = 60
PLUGIN_USER = "spicealert"
_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_HOSTS_ADDRS = ("0.0.0.0", "127.0.0.1")  # noqa: S104
_SKIP_HOSTS = {"localhost", "localhost.localdomain", "local", "broadcasthost", "0.0.0.0"}  # noqa: S104


@dataclass
class Lists:
    domains: set[str] = field(default_factory=set)
    ips: set[str] = field(default_factory=set)
    nets: set[str] = field(default_factory=set)


def clean(lines: Iterable[str]) -> Lists:
    """Accept plain domains, hosts-file lines, IPs and CIDRs; drop comments and junk."""
    out = Lists()
    for raw in lines:
        line = re.split(r"[#;]", raw, maxsplit=1)[0].strip().lower()
        if not line:
            continue
        fields = line.split()
        # hosts format: "0.0.0.0 domain" / "127.0.0.1 domain"
        hosts_line = len(fields) >= 2 and fields[0] in _HOSTS_ADDRS
        token = fields[1] if hosts_line else fields[0]
        token = token.removeprefix("*.").rstrip(".")
        if token in _SKIP_HOSTS:
            continue
        try:
            if "/" in token:
                net = ipaddress.ip_network(token, strict=False)
                if net.is_global:
                    out.nets.add(str(net))
            else:
                ip = ipaddress.ip_address(token)
                if ip.is_global:
                    out.ips.add(str(ip))
            continue
        except ValueError:
            pass
        if _DOMAIN.match(token):
            out.domains.add(token)
    return out


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")  # hidden: the daemon ignores dotfiles
    tmp.write_text(text)
    tmp.replace(path)


def write_lists(lists_dir: Path, source: str, lists: Lists) -> dict[str, int]:
    """One file per source and kind. Domain lists must be hosts format for opensnitch."""
    content = {
        "domains": "".join(f"0.0.0.0 {d}\n" for d in sorted(lists.domains)),
        "ips": "".join(f"{i}\n" for i in sorted(lists.ips)),
        "nets": "".join(f"{n}\n" for n in sorted(lists.nets)),
    }
    counts = {}
    for kind, text in content.items():
        f = lists_dir / kind / f"{source}.txt"
        if text:
            _atomic_write(f, text)
        else:
            f.unlink(missing_ok=True)
        counts[kind] = text.count("\n")
    return counts


def remove_stale_lists(lists_dir: Path, keep: Iterable[str]) -> None:
    keep = set(keep)
    for f in lists_dir.glob("*/*.txt"):
        if f.stem not in keep:
            f.unlink()


@dataclass
class Result:
    ok: bool
    stdout: str
    error: str = ""


def run(plugin: Path, state: Path, stdin: str = "", timeout: int = TIMEOUT) -> Result:
    """Run a plugin with a minimal environment, as the unprivileged user when root."""
    plugin_state = state / "plugins" / plugin.name.split(".", 1)[0]
    plugin_state.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "SPICEALERT_STATE_DIR": str(plugin_state),
    }
    cmd = [str(plugin)]
    if is_root():
        try:
            pw = pwd.getpwnam(PLUGIN_USER)
        except KeyError:
            return Result(False, "", f"system user '{PLUGIN_USER}' is missing")
        os.chown(plugin_state, pw.pw_uid, pw.pw_gid)
        cmd = [
            "setpriv",
            f"--reuid={pw.pw_uid}",
            f"--regid={pw.pw_gid}",
            "--init-groups",
            "--",
            *cmd,
        ]
    try:
        r = subprocess.run(
            cmd,
            input=stdin,
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
            cwd=plugin_state,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return Result(False, "", f"timed out after {timeout}s")
    except OSError as e:
        return Result(False, "", str(e))
    if r.returncode != 0:
        return Result(False, r.stdout, f"exit {r.returncode}: {r.stderr.strip()[-500:]}")
    return Result(True, r.stdout)


@dataclass(frozen=True)
class Finding:
    plugin: str
    severity: str
    message: str


def parse_findings(plugin: str, stdout: str) -> list[Finding]:
    findings = []
    for line in stdout.splitlines():
        severity, sep, message = line.partition("\t")
        if sep and severity in ("info", "warning", "critical") and message.strip():
            findings.append(Finding(plugin, severity, message.strip()))
    return findings


def events_jsonl(events: Iterable[dict[str, Any]]) -> str:
    return "".join(
        json.dumps({**e, "program": program.label(e)}, sort_keys=True) + "\n" for e in events
    )
