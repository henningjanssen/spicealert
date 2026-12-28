"""Generate OpenSnitch rule files (the JSON format of daemon/rule/rule.go, v1.6).

OpenSnitch evaluates rules sorted by name; the first matching deny/reject or
precedence rule wins, otherwise the last matching allow. So blocklist denies
beat our exclusion allows no matter how they sort.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from spicealert.config import Config, Exclude, load_preset, presets, program_of
from spicealert.env import Paths

PREFIX = "spicealert-"
LIST_KINDS = {"domains": "lists.domains", "ips": "lists.ips", "nets": "lists.nets"}

Rule = dict[str, Any]


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60] or "rule"


def _op(type_: str, operand: str, data: str, lst: list[Rule] | None = None) -> Rule:
    return {"type": type_, "operand": operand, "data": data, "sensitive": False, "list": lst or []}


def make_rule(
    name: str, description: str, action: str, operator: Rule, *, precedence: bool = False
) -> Rule:
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "created": now,
        "updated": now,
        "name": name,
        "description": description,
        "action": action,
        "duration": "always",
        "operator": operator,
        "enabled": True,
        "precedence": precedence,
        "nolog": False,
    }


def host_regex(hosts: list[str]) -> str:
    """'a.example' matches exactly; '*.b.example' matches b.example and any subdomain."""
    parts = [
        rf"(?:[a-z0-9_-]+\.)*{re.escape(h[2:])}" if h.startswith("*.") else re.escape(h)
        for h in hosts
    ]
    return f"^(?:{'|'.join(parts)})$"


def exclusion_rule(item: Exclude, paths: Paths, uid: int | None = None) -> Rule:
    """Allow rule for a program (preset or absolute path), optionally narrowed to
    destination hosts/ports and scoped to one uid. All conditions must match (AND)."""
    program = program_of(item)
    if program.startswith("/"):
        conds = [_op("simple", "process.path", program)]
        label, what = _slug(program), program
    else:
        preset = load_preset(presets(paths)[program])
        conds = [_op("regexp", "process.path", preset.regex)]
        label, what = program, preset.description or program
    desc = f"spicealert exclusion: {what}"
    if isinstance(item, dict):
        hosts, ports = item.get("hosts", []), item.get("ports", [])
        if hosts:
            conds.append(_op("regexp", "dest.host", host_regex(hosts)))
            desc += f", hosts {', '.join(hosts)}"
        if ports:
            conds.append(_op("regexp", "dest.port", f"^(?:{'|'.join(map(str, ports))})$"))
            desc += f", ports {', '.join(map(str, ports))}"
        digest = hashlib.sha256(json.dumps(item, sort_keys=True).encode()).hexdigest()[:8]
        label = f"{label}-{digest}"  # one program may have several narrowed entries
    prefix = PREFIX
    if uid is not None:
        conds.append(_op("simple", "user.id", str(uid)))
        prefix, desc = f"{PREFIX}u{uid}-", f"{desc} (uid {uid})"
    op = conds[0] if len(conds) == 1 else _op("list", "list", "", conds)
    return make_rule(f"{prefix}allow-{label}", desc, "allow", op)


def blocklist_rules(paths: Paths) -> list[Rule]:
    return [
        make_rule(
            f"{PREFIX}deny-blocklist-{kind}",
            f"spicealert: deny destinations listed in {paths.lists_dir / kind}",
            "deny",
            _op("lists", operand, str(paths.lists_dir / kind)),
            precedence=True,
        )
        for kind, operand in LIST_KINDS.items()
    ]


def system_rules(cfg: Config, paths: Paths) -> list[Rule]:
    rules = [exclusion_rule(i, paths) for i in cfg.exclude] + blocklist_rules(paths)
    if cfg.mode == "passive":
        # The daemon asks the UI about every connection without a matching rule, and the UI's
        # disable_popups doesn't stop that (dialogs/prompt.py). So always match; denies still win.
        desc = "spicealert passive mode: allow and log everything else"
        rules.append(make_rule(f"{PREFIX}allow-all", desc, "allow", _op("simple", "true", "")))
    return rules


def user_rules(cfg: Config, paths: Paths, uid: int) -> list[Rule]:
    return [exclusion_rule(i, paths, uid) for i in cfg.user_exclude]


def _same(a: Rule, b: Rule) -> bool:
    def strip(r: Rule) -> Rule:
        return {k: v for k, v in r.items() if k not in ("created", "updated")}

    return strip(a) == strip(b)


def sync(rules_dir: Path, wanted: list[Rule], scope: str) -> tuple[list[str], list[str]]:
    """Make the spicealert-owned files of `scope` match `wanted`.

    scope "system" owns spicealert-* except spicealert-u<uid>-*; scope "u<uid>" owns
    spicealert-u<uid>-*. Files outside the scope are never touched. Unchanged rules
    are not rewritten, so the daemon doesn't reload them.
    """

    def owned(name: str) -> bool:
        if not name.startswith(PREFIX):
            return False
        is_user = re.match(rf"{PREFIX}u\d+-", name) is not None
        return name.startswith(f"{PREFIX}{scope}-") if scope != "system" else not is_user

    rules_dir.mkdir(parents=True, exist_ok=True)
    written, removed = [], []
    want = {r["name"]: r for r in wanted}
    for name, rule in want.items():
        f = rules_dir / f"{name}.json"
        try:
            if _same(json.loads(f.read_text()), rule):
                continue
        except (OSError, ValueError):
            pass
        tmp = rules_dir / f".{name}.tmp"  # dotfiles: the daemon only loads *.json
        text = json.dumps(rule, indent=2) + "\n"
        tmp.write_text(text)
        tmp.replace(f)
        # The daemon ignores renames and reloads only on a write (daemon/rule/loader.go,
        # liveReloadWorker), so write the same bytes again, without truncating.
        with f.open("r+") as fh:
            fh.write(text)
        written.append(name)
    for f in rules_dir.glob(f"{PREFIX}*.json"):
        if owned(f.stem) and f.stem not in want:
            f.unlink()
            removed.append(f.stem)
    return written, removed
