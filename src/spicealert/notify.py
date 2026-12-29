"""Findings go to the journal always, and to desktop sessions of selected users."""

from __future__ import annotations

import grp
import pwd
import subprocess
import sys
import time
from pathlib import Path

from spicealert.config import load
from spicealert.env import Paths, which

SEVERITIES = {"info": "info", "warning": "warning", "critical": "crit"}
URGENCY = {"info": "low", "warning": "normal", "critical": "critical"}
APPRISE_TYPE = {"info": "info", "warning": "warning", "critical": "failure"}
APPRISE_CONFIG = "apprise.yml"  # Apprise's own format, in /etc/spicealert, mode 0600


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
    """Send to every listed user with a running session bus who hasn't opted out or snoozed."""
    if not which("notify-send") or not which("setpriv"):
        return 0
    sent = 0
    for pw in resolve_users(users):
        bus = paths.run_user / str(pw.pw_uid) / "bus"
        if not bus.exists():
            continue
        cfg, _ = load(paths, uid=pw.pw_uid, trusted=False)
        if cfg.notify == "none" or cfg.snooze_until > time.time():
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


def apprise_config(paths: Paths) -> Path:
    return paths.etc / APPRISE_CONFIG


def apprise(paths: Paths, severity: str, message: str) -> bool:
    """Send through every service in /etc/spicealert/apprise.yml (ntfy, email, Matrix,
    Telegram, ...). Does nothing without that file or the apprise CLI."""
    cfg = apprise_config(paths)
    if not cfg.exists() or not which("apprise"):
        return False
    cmd = ["apprise", "-c", str(cfg), "-n", APPRISE_TYPE.get(severity, "warning")]
    cmd += ["-t", f"spicealert: {severity}", "-b", message]
    try:
        return subprocess.run(cmd, check=False, timeout=30, capture_output=True).returncode == 0
    except subprocess.TimeoutExpired:
        return False
