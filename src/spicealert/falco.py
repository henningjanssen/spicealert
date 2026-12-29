"""Falco engine: generate rules from watch.Rule and parse Falco's JSON alerts.

Files spicealert owns (Falco >= 0.38 reads both directories by default and reloads
them on change, `watch_config_files: true`):

  /etc/falco/rules.d/spicealert.yaml    one Falco rule per watch.Rule
  /etc/falco/config.d/spicealert.yaml   json_output + syslog_output, so alerts reach
                                        journald as SYSLOG_IDENTIFIER=falco;
                                        rule_matching, so every matching rule alerts

Both are written as JSON, which is valid YAML: no YAML library needed. Falco's own
default rules stay active; their alerts are parsed the same way.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from spicealert import program, watch
from spicealert.env import write_if_changed

IDENTIFIER = "falco"
RULES_FILE = Path("rules.d") / "spicealert.yaml"
CONFIG_FILE = Path("config.d") / "spicealert.yaml"
CONFIG = {
    "json_output": True,
    "json_include_output_property": True,
    "syslog_output": {"enabled": True},
    # Default "first" lets Falco's own rules (and our watch rules) hide later ones.
    "rule_matching": "all",
}
SERVICES = ("falco-modern-bpf.service", "falco-kmod.service", "falco-bpf.service")

# The open_read macro of falco_rules.yaml, inlined so our rules load without it.
OPEN_READ = (
    "evt.type in (open, openat, openat2) and evt.is_open_read=true "
    "and fd.typechar='f' and fd.num>=0"
)
PRIORITY = {"info": "INFORMATIONAL", "warning": "WARNING", "critical": "CRITICAL"}
SEVERITY = {
    "emergency": "critical",
    "alert": "critical",
    "critical": "critical",
    "error": "warning",
    "warning": "warning",
}
OUTPUT = (
    "file=%fd.name exe=%proc.exepath uid=%user.uid pid=%proc.pid "
    "cwd=%proc.cwd cmdline=%proc.cmdline"
)
PARENTS = range(1, 5)  # levels of parent processes to record, 1 = the direct parent
OUTPUT += "".join(f" parent{i}=%proc.aexepath[{i}] cmdline{i}=%proc.acmdline[{i}]" for i in PARENTS)


def _q(value: str) -> str:
    return json.dumps(value)  # watch.path_error keeps paths free of quotes and backslashes


def _any_of(
    field: str, exact: tuple[str, ...], prefixes: tuple[str, ...], suffixes: tuple[str, ...] = ()
) -> str:
    parts = [f"{field} in ({', '.join(map(_q, exact))})"] if exact else []
    parts += [f"{field} startswith {_q(p)}" for p in prefixes]
    if suffixes:
        # One set lookup on the file name spares most opens the suffix comparisons.
        names = dict.fromkeys(s.rsplit("/", 1)[1] for s in suffixes)
        ends = " or ".join(f"{field} endswith {_q(s)}" for s in suffixes)
        parts.append(f"(fd.filename in ({', '.join(map(_q, names))}) and ({ends}))")
    return f"({' or '.join(parts)})"


def condition(rule: watch.Rule) -> str:
    f = rule.files
    # Path first: it rules out nearly every open, and OPEN_READ costs more (measured).
    cond = f"{_any_of('fd.name', f.exact, f.prefixes, f.suffixes)} and ({OPEN_READ})"
    if rule.only:
        cond += f" and {_any_of('proc.exepath', rule.only.exact, rule.only.prefixes)}"
    if rule.skip:
        cond += f" and not {_any_of('proc.exepath', rule.skip.exact, rule.skip.prefixes)}"
    return cond


def falco_rules(rules: list[watch.Rule]) -> list[dict[str, Any]]:
    out = []
    for r in rules:
        verb = "would be blocked (Falco cannot block)" if r.block else "read"
        out.append(
            {
                "rule": f"spicealert-{r.name}",
                "desc": f"spicealert: {r.description}",
                "condition": condition(r),
                "output": f"spicealert {r.name}: {verb} ({OUTPUT})",
                "priority": PRIORITY[r.severity],
                "tags": ["spicealert"],
            }
        )
    return out


def sync(falco_etc: Path, rules: list[watch.Rule]) -> bool:
    """Write the rules and the config drop-in; True if anything changed."""
    changed = write_if_changed(
        falco_etc / RULES_FILE, json.dumps(falco_rules(rules), indent=2) + "\n"
    )
    return write_if_changed(falco_etc / CONFIG_FILE, json.dumps(CONFIG, indent=2) + "\n") or changed


def remove(falco_etc: Path) -> bool:
    found = [f for f in (falco_etc / RULES_FILE, falco_etc / CONFIG_FILE) if f.exists()]
    for f in found:
        f.unlink()
    return bool(found)


def active() -> bool:
    return any(
        subprocess.run(["systemctl", "is-active", "--quiet", s], check=False).returncode == 0
        for s in SERVICES
    )


def parse(message: str) -> dict[str, Any] | None:
    """A Falco JSON alert -> spicealert file event. Non-JSON lines (Falco's own log
    messages share the identifier) are skipped."""
    try:
        alert = json.loads(message)
    except ValueError:
        return None
    if not isinstance(alert, dict) or "rule" not in alert:
        return None
    fields = alert.get("output_fields") or {}

    def num(key: str) -> int:
        try:
            return int(fields.get(key, -1))
        except (TypeError, ValueError):
            return -1

    rule = str(alert["rule"])
    return {
        "kind": "file",
        "engine": "falco",
        "uid": num("user.uid"),
        "pid": num("proc.pid"),
        "process": str(fields.get("proc.exepath") or fields.get("proc.name") or ""),
        "args": str(fields.get("proc.cmdline") or ""),
        "cwd": str(fields.get("proc.cwd") or ""),
        "parents": [
            program.label({"process": exe, "args": fields.get(f"proc.acmdline[{i}]") or ""})
            for i in PARENTS
            if (exe := fields.get(f"proc.aexepath[{i}]")) not in (None, "", "<NA>")
        ],
        "parent_name": str(fields.get("proc.pname") or ""),  # only in Falco's own rules
        "path": str(fields.get("fd.name") or ""),
        "access": "read",
        "rule": rule,
        "severity": SEVERITY.get(str(alert.get("priority", "")).lower(), "info"),
        "output": str(alert.get("output", "")),
    }
