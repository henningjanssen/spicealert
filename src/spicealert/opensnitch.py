"""Patch OpenSnitch's own config files, touching only the keys spicealert owns."""

from __future__ import annotations

import configparser
import io
import json
import subprocess
from pathlib import Path
from typing import Any

from spicealert.env import write_if_changed

# Connection events go to the local syslog (journald) as CSV. In opensnitch 1.6 the
# local syslog logger only supports rfc5424 and csv, and always tags "opensnitch".
SYSLOG_LOGGER = {"Name": "syslog", "Format": "csv", "Tag": "opensnitch", "Workers": 2}

# UI popup actions are indexes: opensnitch/config.py ACTION_DENY_IDX=0, ACTION_ALLOW_IDX=1
UI_ACTION = {"popup": 1, "passive": 1, "strict": 0}
DAEMON_ACTION = {"popup": "allow", "passive": "allow", "strict": "deny"}


def patch_daemon_config(
    path: Path, *, mode: str, proc_monitor: bool, intercept_unknown: bool = False
) -> bool:
    """Set DefaultAction, InterceptUnknown, the CSV syslog logger and (on request) the
    /proc monitor. InterceptUnknown makes the daemon evaluate and log connections it
    can't map to a local process (e.g. forwarded container traffic) instead of passing
    them silently with the default action (daemon/main.go onPacket, v1.6)."""
    cfg: dict[str, Any] = json.loads(path.read_text()) if path.exists() else {}
    cfg["DefaultAction"] = DAEMON_ACTION[mode]
    cfg["InterceptUnknown"] = intercept_unknown
    if proc_monitor:
        cfg["ProcMonitorMethod"] = "proc"
    server = cfg.setdefault("Server", {})
    loggers = [lg for lg in server.get("Loggers") or [] if lg.get("Name") != "syslog"]
    server["Loggers"] = [*loggers, SYSLOG_LOGGER]
    return write_if_changed(path, json.dumps(cfg, indent=4) + "\n")


FW_TAG = "spicealert:"  # Description prefix of the system firewall rules spicealert owns


def _stmt(name: str, key: str, value: str = "") -> dict[str, Any]:
    return {"Statement": {"Op": "", "Name": name, "Values": [{"Key": key, "Value": value}]}}


def _fw_rule(
    description: str, expressions: list[dict[str, Any]], target: str, params: str = ""
) -> dict[str, Any]:
    return {
        "Enabled": True,
        "Position": "0",
        "Description": f"{FW_TAG} {description}",
        "Parameters": "",
        "Expressions": expressions,
        "Target": target,
        "TargetParameters": params,
    }


def forward_rules(interfaces: list[str]) -> list[dict[str, Any]]:
    """nftables rules (system-fw.json format, opensnitch 1.6) that send traffic leaving
    container/VM bridges to OpenSnitch's queue 0, like its own OUTPUT interception.

    Per interface pattern, in order: traffic between two ports of the same bridge is
    left alone; DNS answers going *to* the bridge are queued so the daemon learns host
    names; new connections coming *from* the bridge are queued for a verdict.
    """
    rules: list[dict[str, Any]] = []
    for iface in interfaces:
        rules += [
            _fw_rule(
                f"skip traffic within {iface}",
                [_stmt("iifname", iface), _stmt("oifname", iface)],
                "accept",
            ),
            _fw_rule(
                f"learn DNS answers for {iface}",
                [_stmt("oifname", iface), _stmt("udp", "sport", "53")],
                "queue",
                "num 0",
            ),
            _fw_rule(
                f"intercept new connections from {iface}",
                [_stmt("iifname", iface), _stmt("ct", "state", "new")],
                "queue",
                "num 0",
            ),
        ]
    return rules


def patch_system_fw(path: Path, interfaces: list[str]) -> bool:
    """Replace spicealert's rules in the inet/mangle/forward chain; keep everything else."""
    if not path.exists():
        return False  # no nftables system firewall config: nothing we can safely extend
    fw: dict[str, Any] = json.loads(path.read_text())
    chains = [ch for group in fw.get("SystemRules") or [] for ch in group.get("Chains") or []]
    chain = next(
        (
            ch
            for ch in chains
            if ch.get("Table") == "mangle"
            and ch.get("Hook") == "forward"
            and ch.get("Family") == "inet"
        ),
        None,
    )
    if chain is None:
        chain = {
            "Name": "forward",
            "Table": "mangle",
            "Family": "inet",
            "Priority": "",
            "Type": "mangle",
            "Hook": "forward",
            "Policy": "accept",
            "Rules": [],
        }
        fw.setdefault("SystemRules", []).append({"Chains": [chain]})
    current = chain.get("Rules") or []
    others = [r for r in current if not str(r.get("Description", "")).startswith(FW_TAG)]
    wanted = forward_rules(interfaces)
    # The OpenSnitch UI saves this file reformatted and with extra keys (UUID, Table, Chain).
    # That is not a change: writing it back would restart the daemon for nothing.
    if (
        len(current) == len(wanted) + len(others)
        and all({**r, **w} == r for r, w in zip(current, wanted, strict=False))
        and (fw.get("Enabled") or not interfaces)
    ):
        return False
    chain["Rules"] = wanted + others
    if interfaces:
        fw["Enabled"] = True
    return write_if_changed(path, json.dumps(fw, indent=2) + "\n")


def ui_settings_path(home: Path) -> Path:
    return home / ".config" / "opensnitch" / "settings.conf"


def patch_ui_settings(path: Path, *, mode: str, timeout: int) -> bool:
    """Patch the Qt UI's QSettings ini; every key spicealert doesn't own is preserved."""
    ini = configparser.ConfigParser(interpolation=None, strict=False)
    ini.optionxform = str  # type: ignore[assignment,method-assign]  # QSettings keys are case-sensitive
    if path.exists():
        ini.read(path)
    if not ini.has_section("global"):
        ini.add_section("global")
    ini["global"]["default_action"] = str(UI_ACTION[mode])
    ini["global"]["default_timeout"] = str(timeout)
    ini["global"]["disable_popups"] = "true" if mode == "passive" else "false"
    out = io.StringIO()
    ini.write(out, space_around_delimiters=False)
    return write_if_changed(path, out.getvalue())


def restart_daemon() -> bool:
    r = subprocess.run(["systemctl", "try-restart", "opensnitch.service"], check=False)
    return r.returncode == 0


def daemon_active() -> bool:
    r = subprocess.run(["systemctl", "is-active", "--quiet", "opensnitch.service"], check=False)
    return r.returncode == 0
