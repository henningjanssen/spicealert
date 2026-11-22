"""Engine-neutral model of which files are watched or blocked, and for which programs.

Watch presets (presets/watch/<name>.toml) name files; readers presets
(presets/readers/<name>.toml) name trusted programs. `rules()` turns the config into
`Rule`s that both engines can express: exact paths, directory prefixes and path
suffixes for files; exact paths and prefixes for programs. Falco and Tetragon both
have these operators, Tetragon has no globs, so neither has this model.
"""

from __future__ import annotations

import pwd
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from spicealert.config import Config

SEVERITIES = ("info", "warning", "critical")
# Paths end up quoted inside Falco conditions and Tetragon policies: keep them boring.
_ABS = re.compile(r"^/(?:[A-Za-z0-9._@+ -]+/?)*$")
_REL = re.compile(r"^[A-Za-z0-9._@+ -]+(?:/[A-Za-z0-9._@+ -]+)*/?$")
_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
LOGIN_PRESET = "login"  # readers a block on the shadow preset must keep allowing
SHADOW_PRESET = "shadow"


def path_error(entry: object, *, home: bool) -> str | None:
    rx = _REL if home else _ABS
    what = "paths relative to a home directory" if home else "absolute paths"
    if not isinstance(entry, str) or not rx.match(entry) or ".." in entry.split("/"):
        return f"must be {what} (letters, digits, ._@+- and spaces; no '..' or globs)"
    return None


def program_error(entry: object) -> str | None:
    """A readers preset name or an absolute program path (a trailing '/' = prefix)."""
    if isinstance(entry, str) and (_NAME.match(entry) or not path_error(entry, home=False)):
        return None
    return f"'{entry}' is neither a readers preset name nor an absolute program path"


def _str_list(item: dict[str, Any], key: str) -> list[Any]:
    value = item.get(key, [])
    return value if isinstance(value, list) else [None]


def _files_error(item: dict[str, Any]) -> str | None:
    if any(not isinstance(w, str) or not _NAME.match(w) for w in _str_list(item, "watch")):
        return "'watch' must be a list of watch preset names"
    for key, home in (("paths", False), ("home", True)):
        for p in _str_list(item, key):
            if err := path_error(p, home=home):
                return f"'{key}' {err}"
    if not any(item.get(k) for k in ("watch", "paths", "home")):
        return "needs 'watch', 'paths' and/or 'home'"
    return None


def exclude_error(item: object) -> str | None:
    """files.exclude: a program, or {program, watch/paths/home} to narrow it."""
    if isinstance(item, str):
        return program_error(item) if not item.startswith("!") else None
    if not isinstance(item, dict):
        return "files.exclude entries must be strings or tables"
    if unknown := set(item) - {"program", "watch", "paths", "home"}:
        return f"unknown files.exclude key(s): {', '.join(sorted(unknown))}"
    if err := program_error(item.get("program")):
        return err
    if err := _files_error(item):
        return f"files.exclude: {err} (else use the plain program)"
    return None


def block_error(item: object) -> str | None:
    """files.block: {name, watch/paths/home, program | except}."""
    if isinstance(item, str):
        return None if item.startswith("!") else "files.block entries must be tables"
    if not isinstance(item, dict):
        return "files.block entries must be tables"
    if unknown := set(item) - {"name", "watch", "paths", "home", "program", "except"}:
        return f"unknown files.block key(s): {', '.join(sorted(unknown))}"
    if not isinstance(item.get("name"), str) or not _NAME.match(item["name"]):
        return "files.block needs a 'name' (lowercase letters, digits, '-')"
    if err := _files_error(item):
        return f"files.block: {err}"
    if "program" in item and "except" in item:
        return "files.block: use 'program' (block only it) or 'except' (block all others)"
    if "program" in item and (err := program_error(item["program"])):
        return err
    for p in _str_list(item, "except"):
        if err := program_error(p):
            return err
    return None


def entry_name(item: Any) -> str:
    """What a "!name" tombstone refers to."""
    if isinstance(item, str):
        return item
    return str(item.get("program") or item.get("name") or "")


# --- presets ----------------------------------------------------------------------------


@dataclass(frozen=True)
class WatchPreset:
    name: str
    description: str
    severity: str
    paths: tuple[str, ...]
    home: tuple[str, ...]


def load_watch(path: Path) -> WatchPreset:
    data = tomllib.loads(path.read_text())
    desc, sev = data.get("description", ""), data.get("severity", "warning")
    paths, home = data.get("paths", []), data.get("home", [])
    if not isinstance(desc, str) or sev not in SEVERITIES:
        raise ValueError(f"needs 'description' and severity one of {', '.join(SEVERITIES)}")
    if not isinstance(paths, list) or not isinstance(home, list) or not (paths or home):
        raise ValueError("needs 'paths' and/or 'home' lists")
    for entries, is_home in ((paths, False), (home, True)):
        for p in entries:
            if err := path_error(p, home=is_home):
                raise ValueError(f"'{p}' {err}")
    return WatchPreset(path.stem, desc, sev, tuple(paths), tuple(home))


def load_readers(path: Path) -> tuple[str, ...]:
    data = tomllib.loads(path.read_text())
    programs = data.get("programs")
    if (
        not isinstance(programs, list)
        or not programs
        or not isinstance(data.get("description"), str)
    ):
        raise ValueError("needs 'description' and a non-empty 'programs' list")
    for p in programs:
        if path_error(p, home=False):
            raise ValueError(f"'{p}' is not an absolute program path")
    return tuple(programs)


def check_preset(path: Path, kind: str) -> str | None:
    try:
        load_watch(path) if kind == "watch" else load_readers(path)
    except (OSError, ValueError) as e:  # TOMLDecodeError is a ValueError
        return str(e)
    return None


# --- rules ------------------------------------------------------------------------------


@dataclass(frozen=True)
class Match:
    """Files: exact paths, directory prefixes ('/x/'), suffixes ('/.ssh/id_rsa')."""

    exact: tuple[str, ...] = ()
    prefixes: tuple[str, ...] = ()
    suffixes: tuple[str, ...] = ()

    def covers(self, path: str) -> bool:
        return (
            path in self.exact
            or any(path.startswith(p) for p in self.prefixes)
            or any(path.endswith(s) for s in self.suffixes)
        )

    def __bool__(self) -> bool:
        return bool(self.exact or self.prefixes or self.suffixes)


@dataclass(frozen=True)
class Programs:
    exact: tuple[str, ...] = ()
    prefixes: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.exact or self.prefixes)


@dataclass(frozen=True)
class Rule:
    name: str  # unique, [a-z0-9-]
    description: str
    severity: str
    files: Match
    only: Programs = field(default_factory=Programs)  # empty: any program
    skip: Programs = field(default_factory=Programs)  # never reported or blocked
    block: bool = False


def homes() -> list[str]:
    """Home directories of root and regular users, for home/ directory entries."""
    found = {"/root"}
    for pw in pwd.getpwall():
        if pw.pw_uid >= 1000 and pw.pw_uid != 65534 and pw.pw_dir.startswith("/home/"):
            found.add(pw.pw_dir.rstrip("/"))
    return sorted(found)


def match_of(paths: list[str], home: list[str], home_dirs: list[str]) -> Match:
    """home files match as suffixes (any user, also new ones); home directories are
    expanded per existing home (shortcut: new users need `spicealert apply`)."""
    return Match(
        exact=tuple(p for p in paths if not p.endswith("/")),
        prefixes=tuple(p for p in paths if p.endswith("/"))
        + tuple(f"{h}/{e}" for e in home if e.endswith("/") for h in home_dirs),
        suffixes=tuple(f"/{e}" for e in home if not e.endswith("/")),
    )


def _programs(names: list[str], readers: dict[str, Path]) -> Programs:
    flat: list[str] = []
    for n in names:
        flat += list(load_readers(readers[n])) if not n.startswith("/") else [n]
    flat = list(dict.fromkeys(flat))
    return Programs(
        exact=tuple(p for p in flat if not p.endswith("/")),
        prefixes=tuple(p for p in flat if p.endswith("/")),
    )


def rules(
    cfg: Config,
    watch_presets: dict[str, Path],
    readers: dict[str, Path],
    home_dirs: list[str] | None = None,
) -> list[Rule]:
    """One Rule per watch preset (more when a narrowed exclusion splits its files),
    plus one per block entry. References must have been validated (config.check_refs)."""
    home_dirs = homes() if home_dirs is None else home_dirs
    plain = [e for e in cfg.files_exclude if isinstance(e, str)]
    narrowed = [e for e in cfg.files_exclude if isinstance(e, dict)]
    out: list[Rule] = []
    for wname in cfg.files_watch:
        preset = load_watch(watch_presets[wname])
        base = plain + [e["program"] for e in narrowed if wname in e.get("watch", [])]
        # files that some narrowed exclusion names directly get their own rule
        groups: dict[tuple[str, ...], tuple[list[str], list[str]]] = {}
        for key, entries in (("paths", preset.paths), ("home", preset.home)):
            for p in entries:
                extra = [e["program"] for e in narrowed if p in e.get(key, [])]
                skip = tuple(dict.fromkeys(base + extra))
                grp = groups.setdefault(skip, ([], []))
                grp[0 if key == "paths" else 1].append(p)
        for i, (skip, (gpaths, ghome)) in enumerate(groups.items()):
            out.append(
                Rule(
                    name=wname if i == 0 else f"{wname}-{i + 1}",
                    description=preset.description,
                    severity=preset.severity,
                    files=match_of(gpaths, ghome, home_dirs),
                    skip=_programs(list(skip), readers),
                )
            )
    for b in cfg.files_block:
        bpaths, bhome = list(b.get("paths", [])), list(b.get("home", []))
        for w in b.get("watch", []):
            preset = load_watch(watch_presets[w])
            bpaths += preset.paths
            bhome += preset.home
        only = _programs([b["program"]], readers) if "program" in b else Programs()
        spared = Programs() if "program" in b else _programs(plain + b.get("except", []), readers)
        who = f"{b['program']}" if "program" in b else "all programs except trusted ones"
        out.append(
            Rule(
                name=f"block-{b['name']}",
                description=f"block {who}",
                severity="critical",
                files=match_of(bpaths, bhome, home_dirs),
                only=only,
                skip=spared,
                block=True,
            )
        )
    return out


def lockout_error(
    cfg: Config, watch_presets: dict[str, Path], readers: dict[str, Path]
) -> str | None:
    """A block on the password database that doesn't spare the login tools would lock
    everyone out (sudo, login, sshd, passwd)."""
    if SHADOW_PRESET not in watch_presets or LOGIN_PRESET not in readers:
        return None
    shadow = load_watch(watch_presets[SHADOW_PRESET]).paths
    login = set(load_readers(readers[LOGIN_PRESET]))
    for r in rules(cfg, watch_presets, readers, home_dirs=[]):
        if not r.block or not any(r.files.covers(p) for p in shadow):
            continue
        spared = set(r.skip.exact) if not r.only else login - set(r.only.exact)
        if r.only and any(p.startswith(r.only.prefixes) for p in login):
            spared = set()
        if not login <= spared:
            return (
                f"files.block '{r.name.removeprefix('block-')}' covers {', '.join(shadow)} "
                f"but would also block the '{LOGIN_PRESET}' readers: this locks everyone out "
                f'(add except = ["{LOGIN_PRESET}"] or narrow it)'
            )
    return None
