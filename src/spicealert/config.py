"""Layered TOML configuration: discovery, validation, merge and the drop-in writer.

Keys live in tables ([net], later [files]); internally they are dotted ("net.mode").

Layers, later wins:
  1. <share>/defaults.toml
  2. <etc>/spicealert.toml
  3. <etc>/conf.d/*.toml           (lexical order)
  4. <user config>/spicealert.toml, <user config>/conf.d/*.toml   (whitelisted keys only)

Scalars override. Lists accumulate; an entry "!name" removes "name"; an empty list
clears everything set before it.
"""

from __future__ import annotations

import json
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from spicealert import observe, watch
from spicealert.env import Paths, user_config_dir

MODES = ("popup", "passive", "strict")
NOTIFY = ("desktop", "none")
ENGINES = ("auto", "falco", "tetragon", "none")


@dataclass(frozen=True)
class Key:
    type: type
    user: bool  # allowed in the user layer
    choices: tuple[str, ...] = ()


SCHEMA: dict[str, Key] = {
    "notify": Key(str, user=True, choices=NOTIFY),
    "notify_users": Key(list, user=False),
    "snooze_until": Key(int, user=True),  # Unix time, written by `spicealert snooze`
    "analyzers": Key(list, user=False),
    "net.mode": Key(str, user=False, choices=MODES),
    "net.popup_timeout": Key(int, user=True),
    "net.exclude": Key(list, user=True),
    "net.sources": Key(list, user=False),
    "net.forward_interfaces": Key(list, user=False),
    "files.engine": Key(str, user=False, choices=ENGINES),
    "files.watch": Key(list, user=False),
    "files.exclude": Key(list, user=False),
    "files.block": Key(list, user=False),
    "observe.components": Key(list, user=False),
    "observe.grafana_host": Key(str, user=False),
    "observe.grafana_port": Key(int, user=False),
}
SECTIONS = sorted({k.split(".")[0] for k in SCHEMA if "." in k})
LIST_KEYS = tuple(k for k, v in SCHEMA.items() if v.type is list)


def attr(key: str) -> str:
    """Config field of a dotted key: net keys keep netalert's names, others get a prefix."""
    return key.removeprefix("net.").replace(".", "_")


def flatten(data: dict[str, Any]) -> dict[str, Any]:
    """{"net": {"mode": x}} -> {"net.mode": x}; non-section keys stay as they are."""
    flat: dict[str, Any] = {}
    for key, value in data.items():
        if key in SECTIONS and isinstance(value, dict):
            flat |= {f"{key}.{k}": v for k, v in value.items()}
        else:
            flat[key] = value
    return flat


# An exclusion is a program (preset name or absolute path), optionally narrowed to
# destinations: {program = "...", hosts = ["a.example", "*.b.example"], ports = [443]}
Exclude = str | dict[str, Any]
EXCLUDE_KEYS = {"program", "hosts", "ports"}
_IFACE = re.compile(r"^[A-Za-z0-9_.-]{1,15}\*?$")  # Linux IFNAMSIZ; trailing * = prefix
_HOST = re.compile(r"^(\*\.)?([a-z0-9_-]+\.)*[a-z0-9_-]+$")


def program_of(item: Exclude) -> str:
    return item if isinstance(item, str) else str(item["program"])


def exclude_error(item: object) -> str | None:
    """Why an exclude entry is malformed, or None. References are checked separately."""
    if isinstance(item, str):
        return None if item else "exclude entries must not be empty"
    if not isinstance(item, dict):
        return "exclude entries must be strings or tables"
    if not isinstance(item.get("program"), str) or not item["program"]:
        return "an exclude table needs 'program' (preset name or absolute path)"
    if unknown := set(item) - EXCLUDE_KEYS:
        return f"unknown exclude key(s): {', '.join(sorted(unknown))}"
    hosts, ports = item.get("hosts", []), item.get("ports", [])
    if not isinstance(hosts, list) or not all(isinstance(h, str) and _HOST.match(h) for h in hosts):
        return "'hosts' must be a list of host names, optionally starting with '*.'"
    if not isinstance(ports, list) or not all(
        isinstance(n, int) and not isinstance(n, bool) and 1 <= n <= 65535 for n in ports
    ):
        return "'ports' must be a list of port numbers 1..65535"
    if not hosts and not ports:
        return "an exclude table needs 'hosts' and/or 'ports' (else use the plain name)"
    return None


@dataclass(frozen=True)
class Problem:
    path: Path
    line: int
    message: str
    warning: bool = False

    def __str__(self) -> str:
        kind = "warning" if self.warning else "error"
        return f"{self.path}:{self.line}: {kind}: {self.message}"


@dataclass(frozen=True)
class Layer:
    path: Path
    data: dict[str, Any]
    user: bool


@dataclass
class Config:
    mode: str = "popup"
    popup_timeout: int = 30
    exclude: list[Exclude] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    analyzers: list[str] = field(default_factory=list)
    notify: str = "desktop"
    snooze_until: int = 0
    notify_users: list[str] = field(default_factory=list)
    forward_interfaces: list[str] = field(default_factory=list)
    user_exclude: list[Exclude] = field(default_factory=list)  # user layer, uid-scoped
    files_engine: str = "auto"
    files_watch: list[str] = field(default_factory=list)
    files_exclude: list[Exclude] = field(default_factory=list)
    files_block: list[dict[str, Any]] = field(default_factory=list)
    observe_components: list[str] = field(default_factory=list)
    observe_grafana_host: str = "127.0.0.1"
    observe_grafana_port: int = 3000
    origin: dict[str, list[Path]] = field(default_factory=dict)


# --- discovery --------------------------------------------------------------------------


def _dir_layer(base: Path, main: str) -> list[Path]:
    files = [base / main] if (base / main).is_file() else []
    return files + sorted((base / "conf.d").glob("*.toml"))


def system_files(paths: Paths) -> list[Path]:
    defaults = paths.share / "defaults.toml"
    return ([defaults] if defaults.is_file() else []) + _dir_layer(paths.etc, "spicealert.toml")


def user_files(uid: int | None = None, *, trusted: bool = True) -> tuple[list[Path], list[Problem]]:
    """Files of a user's layer. When root reads another user's files (trusted=False),
    symlinks and files not owned by that user are skipped."""
    files = _dir_layer(user_config_dir(uid), "spicealert.toml")
    if trusted:
        return files, []
    want = os.getuid() if uid is None else uid
    ok, problems = [], []
    for f in files:
        st = f.lstat()
        if f.is_symlink() or st.st_uid != want:
            problems.append(Problem(f, 1, "skipped: symlink or not owned by the user", True))
        else:
            ok.append(f)
    return ok, problems


# --- parsing and validation -------------------------------------------------------------

_TOML_LINE = re.compile(r"at line (\d+)")


def _line_of(text: str, key: str) -> int:
    """Line of `key` written dotted (net.mode = ...) or inside its [table]."""
    section, _, sub = key.rpartition(".")
    start = 0
    m = re.search(rf"^\s*{re.escape(key)}\s*=", text, re.MULTILINE)
    if not m and section:
        header = re.search(rf"^\s*\[{re.escape(section)}\]", text, re.MULTILINE)
        start = header.end() if header else 0
    if not m:
        m = re.compile(rf"^\s*{re.escape(sub)}\s*=", re.MULTILINE).search(text, start)
    return text.count("\n", 0, m.start()) + 1 if m else 1


def _iface_error(item: object) -> str | None:
    if isinstance(item, str) and _IFACE.match(item):
        return None
    return (
        "'net.forward_interfaces' must be interface names, optionally ending in '*' (e.g. \"br-*\")"
    )


# Per-entry validators of list keys; other lists must hold non-empty strings.
ENTRY_CHECKS = {
    "net.exclude": exclude_error,
    "net.forward_interfaces": _iface_error,
    "files.exclude": watch.exclude_error,
    "files.block": watch.block_error,
}


def value_error(key: str, spec: Key, value: object) -> str | None:
    """Why `value` is not acceptable for `key`, or None."""
    # bool is an int subclass in Python; reject it explicitly
    if not isinstance(value, spec.type) or isinstance(value, bool):
        return f"'{key}' must be {spec.type.__name__}"
    if isinstance(value, list):
        check = ENTRY_CHECKS.get(key)
        for item in value:
            if check:
                if err := check(item):
                    return err
            elif not isinstance(item, str) or not item:
                return f"'{key}' must be a list of non-empty strings"
    if spec.choices and value not in spec.choices:
        return f"'{key}' must be one of {', '.join(spec.choices)}"
    if key == "net.popup_timeout" and isinstance(value, int) and not 1 <= value <= 3600:
        return "'net.popup_timeout' must be 1..3600 seconds"
    if key == "observe.grafana_host" and isinstance(value, str):
        return observe.host_error(value)
    if key == "observe.grafana_port" and isinstance(value, int):
        return observe.port_error(value)
    return None


def parse_file(path: Path, *, user: bool) -> tuple[Layer | None, list[Problem]]:
    try:
        text = path.read_text()
    except OSError as e:
        return None, [Problem(path, 1, f"cannot read: {e.strerror}")]
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        m = _TOML_LINE.search(str(e))
        line = int(m.group(1)) if m else (text.count("\n") or 1)  # "at end of document"
        return None, [Problem(path, line, f"invalid TOML: {e}")]

    problems: list[Problem] = []
    clean: dict[str, Any] = {}
    for key, value in flatten(data).items():
        line = _line_of(text, key)
        spec = SCHEMA.get(key)
        if key in SECTIONS:
            problems.append(Problem(path, line, f"'{key}' must be a table ([{key}])"))
            continue
        if spec is None:
            problems.append(Problem(path, line, f"unknown key '{key}'"))
            continue
        if user and not spec.user:
            problems.append(Problem(path, line, f"'{key}' is not allowed in a user config", True))
            continue
        if err := value_error(key, spec, value):
            problems.append(Problem(path, line, err))
            continue
        clean[key] = value
    return Layer(path, clean, user), problems


def merge(layers: list[Layer]) -> Config:
    cfg = Config()
    for layer in layers:
        for key, value in layer.data.items():
            target = "user_exclude" if layer.user and key == "net.exclude" else attr(key)
            cfg.origin.setdefault(target, []).append(layer.path)
            if key in LIST_KEYS:
                current: list[Exclude] = getattr(cfg, target)
                if not value:  # an explicit empty list clears what earlier layers set
                    current.clear()
                for item in value:
                    if isinstance(item, str) and item.startswith("!"):
                        current[:] = [x for x in current if watch.entry_name(x) != item[1:]]
                    elif item not in current:
                        current.append(item)
            else:
                setattr(cfg, target, value)
    return cfg


def load(
    paths: Paths, *, uid: int | None = None, with_user: bool = True, trusted: bool = True
) -> tuple[Config, list[Problem]]:
    """Merge all layers and validate references. Errors are non-warning Problems."""
    layers: list[Layer] = []
    problems: list[Problem] = []
    files = [(f, False) for f in system_files(paths)]
    if with_user:
        ufiles, skipped = user_files(uid, trusted=trusted)
        problems += skipped
        files += [(f, True) for f in ufiles]
    for f, is_user in files:
        layer, probs = parse_file(f, user=is_user)
        problems += probs
        if layer:
            layers.append(layer)
    cfg = merge(layers)
    problems += check_refs(cfg, paths)
    return cfg, problems


def errors(problems: list[Problem]) -> list[Problem]:
    return [p for p in problems if not p.warning]


# --- references: presets and plugins ----------------------------------------------------


@dataclass(frozen=True)
class Preset:
    name: str
    regex: str
    description: str


PRESET_KINDS = ("exclude", "watch", "readers")  # net exclusions, watched files, trusted readers


def preset_dirs(paths: Paths, kind: str = "exclude") -> list[Path]:
    return [paths.etc / "presets" / kind, paths.share / "presets" / kind]


def presets(paths: Paths, kind: str = "exclude") -> dict[str, Path]:
    found: dict[str, Path] = {}
    for d in reversed(preset_dirs(paths, kind)):  # /etc overrides shipped presets
        for f in sorted(d.glob("*.toml")):
            found[f.stem] = f
    return found


def load_preset(path: Path) -> Preset:
    data = tomllib.loads(path.read_text())
    regex, desc = data.get("regex"), data.get("description", "")
    if not isinstance(regex, str) or not isinstance(desc, str):
        raise ValueError(f"{path}: preset needs a string 'regex' (and optional 'description')")
    re.compile(regex)  # raises re.error
    return Preset(path.stem, regex, desc)


def check_preset(path: Path) -> list[Problem]:
    try:
        load_preset(path)
    except (OSError, ValueError, re.error) as e:  # TOMLDecodeError is a ValueError
        return [Problem(path, 1, f"invalid preset: {e}")]
    return []


def plugin_dirs(paths: Paths, kind: str) -> list[Path]:
    return [paths.etc / f"{kind}.d", paths.share / "plugins" / kind]


def plugins(paths: Paths, kind: str) -> dict[str, Path]:
    """Executable plugins by name (file stem). /etc wins over shipped ones."""
    found: dict[str, Path] = {}
    for d in reversed(plugin_dirs(paths, kind)):
        for f in sorted(d.glob("*")):
            if f.is_file() and os.access(f, os.X_OK) and not f.name.startswith("."):
                found[f.name.split(".", 1)[0]] = f
    return found


def check_refs(cfg: Config, paths: Paths) -> list[Problem]:
    problems: list[Problem] = []
    known = presets(paths)

    def where(key: str) -> Path:
        return (cfg.origin.get(key) or [paths.etc / "spicealert.toml"])[-1]

    for key in ("exclude", "user_exclude"):
        for entry in getattr(cfg, key):
            item = program_of(entry)
            if item.startswith("/"):
                continue
            if item not in known:
                problems.append(Problem(where(key), 1, f"unknown exclude preset '{item}'"))
                continue
            problems += check_preset(known[item])
    for key, kind in (("sources", "sources"), ("analyzers", "analyzers")):
        avail = plugins(paths, kind)
        problems += [
            Problem(where(key), 1, f"unknown or non-executable {kind[:-1]} '{name}'")
            for name in getattr(cfg, key)
            if name not in avail
        ]
    problems += [
        Problem(where("observe_components"), 1, msg)
        for msg in observe.problems(cfg.observe_components)
    ]
    return problems + _check_file_refs(cfg, paths, where)


def _check_file_refs(cfg: Config, paths: Paths, where: Any) -> list[Problem]:
    watches, readers = presets(paths, "watch"), presets(paths, "readers")
    problems: list[Problem] = []
    used: dict[str, set[str]] = {"watch": set(cfg.files_watch), "readers": set()}
    for key in ("files_exclude", "files_block"):
        for entry in getattr(cfg, key):
            items = [entry] if isinstance(entry, str) else [entry.get("program", "")]
            items += [] if isinstance(entry, str) else entry.get("except", [])
            used["readers"] |= {i for i in items if i and not i.startswith("/")}
            used["watch"] |= set([] if isinstance(entry, str) else entry.get("watch", []))
    for kind, known in (("watch", watches), ("readers", readers)):
        key = "files_watch" if kind == "watch" else "files_exclude"
        for name in sorted(used[kind]):
            if name not in known:
                problems.append(Problem(where(key), 1, f"unknown {kind} preset '{name}'"))
            elif err := watch.check_preset(known[name], kind):
                problems.append(Problem(known[name], 1, f"invalid {kind} preset: {err}"))
    if not problems and (err := watch.lockout_error(cfg, watches, readers)):
        problems.append(Problem(where("files_block"), 1, err))
    if cfg.files_block and cfg.files_engine == "falco":
        msg = "Falco cannot block: files.block entries only raise critical alerts"
        problems.append(Problem(where("files_block"), 1, msg, warning=True))
    return problems


# --- the spicealert-owned drop-in ---------------------------------------------------------


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value)  # JSON string literals are valid TOML basic strings
    if isinstance(value, list):
        return f"[{', '.join(_toml_value(v) for v in value)}]"
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{k} = {_toml_value(v)}" for k, v in value.items()) + " }"
    raise TypeError(f"cannot write {type(value).__name__} as TOML")


def dump_toml(data: dict[str, Any]) -> str:
    """Write the flat TOML spicealert's own drop-ins need: scalars, lists, inline tables."""
    lines = ["# Managed by `spicealert` commands. Edits are kept, comments are not."]
    lines += [f"{key} = {_toml_value(value)}" for key, value in data.items()]
    return "\n".join(lines) + "\n"


def local_dropin(paths: Paths, *, user: bool) -> Path:
    base = user_config_dir() if user else paths.etc
    return base / "conf.d" / "50-local.toml"


def snooze_dropin() -> Path:
    return user_config_dir() / "conf.d" / "90-snooze.toml"


def edit_dropin(
    path: Path,
    key: str,
    add: Exclude | None = None,
    remove: str | None = None,
    value: str | int | None = None,
) -> None:
    """Set a scalar, append a list entry, or remove one by name in a drop-in.

    Entries are applied in order when merging, so removal appends a "!name"
    tombstone (also hiding entries from earlier layers) and a later add wins again.
    """
    data: dict[str, Any] = flatten(tomllib.loads(path.read_text())) if path.exists() else {}
    if value is not None:
        data[key] = value
    else:
        items: list[Exclude] = list(data.get(key, []))
        if add is not None:
            items = [i for i in items if i != add] + [add]
        if remove is not None:
            items = [i for i in items if watch.entry_name(i).lstrip("!") != remove]
            items.append(f"!{remove}")
        data[key] = items
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(dump_toml(data))
    tmp.replace(path)
