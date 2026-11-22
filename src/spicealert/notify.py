"""Findings go to the journal always, and to desktop sessions of selected users."""

from __future__ import annotations

import grp
import pwd
import subprocess
import sys

from spicealert.config import load
from spicealert.env import Paths, which

SEVERITIES = {"info": "info", "warning": "warning", "critical": "crit"}
URGENCY = {"info": "low", "warning": "normal", "critical": "critical"}


def journal(severity: str, message: str) -> None:
    prio = SEVERITIES.get(severity, "warning")
    if which("logger"):
        subprocess.run(
            ["logger", "-t", "spicealert", "-p", f"user.{prio}", "--", message], check=False
        )
    else:
        print(f"spicealert[{severity}]: {message}", file=sys.stderr)


def resolve_users(entries: list[str]) -> list[pwd.struct_passwd]:
    """'name' or '@group' -> accounts, unknown names are skipped."""
    names: list[str] = []
    for entry in entries:
        if entry.startswith("@"):
            try:
                names += grp.getgrnam(entry[1:]).gr_mem
            except KeyError:
                continue
        else:
            names.append(entry)
    users = []
    for name in dict.fromkeys(names):
        try:
            users.append(pwd.getpwnam(name))
        except KeyError:
            continue
    return users


def desktop(paths: Paths, users: list[str], severity: str, message: str) -> int:
    """Send to every listed user with a running session bus who hasn't opted out."""
    if not which("notify-send") or not which("setpriv"):
        return 0
    sent = 0
    for pw in resolve_users(users):
        bus = paths.run_user / str(pw.pw_uid) / "bus"
        if not bus.exists():
            continue
        cfg, _ = load(paths, uid=pw.pw_uid, trusted=False)
        if cfg.notify == "none":
            continue
        cmd = [
            "setpriv",
            f"--reuid={pw.pw_uid}",
            f"--regid={pw.pw_gid}",
            "--init-groups",
            "env",
            f"DBUS_SESSION_BUS_ADDRESS=unix:path={bus}",
            "notify-send",
            "-a",
            "spicealert",
            "-u",
            URGENCY.get(severity, "normal"),
            "spicealert",
            message,
        ]
        if subprocess.run(cmd, check=False, timeout=10).returncode == 0:
            sent += 1
    return sent
