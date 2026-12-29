"""One thin function per subcommand. Logic lives in the other modules."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Sequence
from functools import partial
from importlib import resources
from pathlib import Path

from spicealert import (
    config,
    containers,
    env,
    files,
    install,
    journal,
    notify,
    observe,
    opensnitch,
    plugins,
    rules,
    watch,
)
from spicealert.config import Config, Problem
from spicealert.env import Paths

SHELLS = {"bash": "spicealert.bash", "zsh": "_spicealert", "fish": "spicealert.fish"}
MAX_DESKTOP_PER_RUN = 5
GRAFANA_WAIT = 120  # seconds; the first start downloads a plugin
ENV_PREFIXES = ("SPICEALERT_", "OPENSNITCH_", "OSRELEASE_", "FALCO_", "TETRAGON_")
PROFILE_MARK = "# spicealert: start the OpenSnitch UI (WSLg)"


class CommandError(Exception):
    """Printed as 'spicealert: <message>', exit code 1."""


def _report(problems: list[Problem]) -> None:
    for p in problems:
        print(p, file=sys.stderr)


def _load(paths: Paths, **kw: object) -> Config:
    cfg, problems = config.load(paths, **kw)  # type: ignore[arg-type]
    _report(problems)
    if config.errors(problems):
        raise CommandError("configuration is invalid, nothing was changed (see above)")
    return cfg


def _require_root(what: str) -> None:
    if not env.is_root():
        raise CommandError(f"'{what}' needs root, run: sudo spicealert {what}")


def _sudo_self(args: list[str]) -> None:
    """Re-run spicealert with sudo, keeping path overrides used by checkouts and tests."""
    keep = [k for k in os.environ if k.startswith(ENV_PREFIXES)]
    cmd = ["sudo"] + ([f"--preserve-env={','.join(keep)}"] if keep else [])
    if not env.which("sudo"):
        raise CommandError(f"needs root: run 'spicealert {' '.join(args)}' as root")
    r = subprocess.run([*cmd, sys.executable, "-I", sys.argv[0], *args], check=False)
    if r.returncode != 0:
        raise CommandError(f"'sudo spicealert {' '.join(args)}' failed")


# --- config ------------------------------------------------------------------------------


def cmd_validate(paths: Paths, files: list[str], user: bool) -> int:
    if files:
        problems = []
        for f in files:
            targets = sorted(Path(f).rglob("*.toml")) if Path(f).is_dir() else [Path(f)]
            for t in targets:
                kind = t.parent.name if t.parent.parent.name == "presets" else ""
                if kind == "exclude":
                    problems += config.check_preset(t)
                elif kind in ("watch", "readers"):
                    err = watch.check_preset(t, kind)
                    problems += [Problem(t, 1, f"invalid {kind} preset: {err}")] if err else []
                else:
                    problems += config.parse_file(t, user=user)[1]
    else:
        problems = config.load(paths)[1]
    _report(problems)
    bad = config.errors(problems)
    if not bad:
        print("configuration is valid")
    return 1 if bad else 0


def cmd_config(paths: Paths) -> int:
    cfg = _load(paths)
    for key in [*config.SCHEMA, "net.user_exclude"]:
        field = "user_exclude" if key == "net.user_exclude" else config.attr(key)
        origin = ", ".join(str(p) for p in cfg.origin.get(field, [])) or "built-in default"
        print(f"{key} = {json.dumps(getattr(cfg, field))}  # {origin}")
    return 0


# --- applying ----------------------------------------------------------------------------


def cmd_apply(paths: Paths, for_user: int | None) -> int:
    _require_root("apply")
    if for_user is not None:
        cfg = _load(paths, uid=for_user, trusted=False)
        written, removed = rules.sync(
            paths.rules_dir, rules.user_rules(cfg, paths, for_user), f"u{for_user}"
        )
    else:
        cfg = _load(paths, with_user=False)
        written, removed = rules.sync(paths.rules_dir, rules.system_rules(cfg, paths), "system")
        for kind in rules.LIST_KINDS:
            (paths.lists_dir / kind).mkdir(parents=True, exist_ok=True)
        proc = env.is_wsl(paths) and env.has_kprobes() is False
        forward = bool(cfg.forward_interfaces) and paths.system_fw.exists()
        if cfg.forward_interfaces and not forward:
            print(
                f"warning: {paths.system_fw} missing, container/VM traffic is not monitored",
                file=sys.stderr,
            )
        changed = opensnitch.patch_system_fw(paths.system_fw, cfg.forward_interfaces)
        if changed:
            print("updated", paths.system_fw)
        if opensnitch.patch_daemon_config(
            paths.daemon_config, mode=cfg.mode, proc_monitor=proc, intercept_unknown=forward
        ):
            print("updated", paths.daemon_config)
            changed = True
        if changed and env.has_systemd():
            opensnitch.restart_daemon()
        _, done = files.apply(cfg, paths)
        grafana = f"{cfg.observe_grafana_host}:{cfg.observe_grafana_port}"
        done += observe.apply(cfg.observe_components, paths, grafana)
        for msg in done:
            print(msg, file=sys.stderr if msg.startswith("warning") else sys.stdout)
    for name in written:
        print("wrote rule", name)
    for name in removed:
        print("removed rule", name)
    return 0


def cmd_user_init(paths: Paths) -> int:
    if env.is_root() and "SUDO_USER" in os.environ:
        raise CommandError("run 'spicealert user-init' as yourself, not with sudo")
    cfg = _load(paths)
    home = Path.home()
    settings = opensnitch.ui_settings_path(home)
    if opensnitch.patch_ui_settings(settings, mode=cfg.mode, timeout=cfg.popup_timeout):
        print(f"updated {settings} (restart the OpenSnitch UI to pick it up)")
    if env.is_wsl(paths):
        profile = home / ".profile"
        text = profile.read_text() if profile.exists() else ""
        if PROFILE_MARK not in text:
            line = (
                'pgrep -u "$(id -u)" -f opensnitch-ui >/dev/null 2>&1 || '
                "(opensnitch-ui >/dev/null 2>&1 &)"
            )
            profile.write_text(f"{text.rstrip()}\n\n{PROFILE_MARK}\n{line}\n".lstrip())
            print(f"added OpenSnitch UI start to {profile}")
    else:
        src = Path("/usr/share/applications/opensnitch_ui.desktop")
        dst = home / ".config" / "autostart" / src.name
        if src.exists() and not dst.exists():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            print(f"enabled UI autostart: {dst}")
    return 0


def _apply_after_edit(paths: Paths, user: bool) -> None:
    if user:
        if env.is_root():
            cmd_apply(paths, os.getuid())
        else:
            _sudo_self(["apply", "--for-user", str(os.getuid())])
    else:
        cmd_apply(paths, None)


def _check_exclude_item(paths: Paths, item: config.Exclude) -> None:
    if err := config.exclude_error(item):
        raise CommandError(err)
    program = config.program_of(item)
    if not program.startswith("/") and program not in config.presets(paths):
        known = ", ".join(sorted(config.presets(paths)))
        raise CommandError(f"'{program}' is neither an absolute path nor a preset ({known})")


def describe_exclude(item: config.Exclude) -> str:
    if isinstance(item, str):
        return item
    limits = [
        f"hosts {' '.join(item['hosts'])}" if item.get("hosts") else "",
        f"ports {' '.join(map(str, item['ports']))}" if item.get("ports") else "",
    ]
    return f"{item['program']} ({'; '.join(x for x in limits if x)})"


def cmd_exclude(
    paths: Paths, item: config.Exclude, user: bool, argv: list[str], *, add: bool
) -> int:
    if add:
        _check_exclude_item(paths, item)
    if not user and not env.is_root():
        _sudo_self(argv)
        return 0
    dropin = config.local_dropin(paths, user=user)
    if add:
        config.edit_dropin(dropin, "net.exclude", add=item)
    else:
        config.edit_dropin(dropin, "net.exclude", remove=config.program_of(item))
    what = describe_exclude(item) if add else f"all exclusions of '{config.program_of(item)}'"
    print(f"{'added exclusion' if add else 'removed'} {what} in {dropin}")
    _apply_after_edit(paths, user)
    return 0


def cmd_mode(paths: Paths, mode: str, argv: list[str]) -> int:
    if not env.is_root():
        _sudo_self(argv)
        return cmd_user_init(paths)  # the popup default lives in the user's UI settings
    config.edit_dropin(config.local_dropin(paths, user=False), "net.mode", value=mode)
    print(f"mode set to {mode}")
    return cmd_apply(paths, None)


def describe_files_entry(item: config.Exclude) -> str:
    if isinstance(item, str):
        return item
    head = item.get("name") or item.get("program", "")
    limits = [
        f"{k} {' '.join(item[k])}" for k in ("watch", "paths", "home", "except") if item.get(k)
    ]
    if item.get("name") and item.get("program"):
        limits.insert(0, f"program {item['program']}")
    return f"{head} ({'; '.join(limits)})"


def _edit_local(paths: Paths, key: str, items: Sequence[config.Exclude], *, add: bool) -> Path:
    """Add or remove list entries in 50-local.toml; restore it if the config gets invalid."""
    dropin = config.local_dropin(paths, user=False)
    before = dropin.read_text() if dropin.exists() else None
    for item in items:
        if add:
            config.edit_dropin(dropin, key, add=item)
        else:
            config.edit_dropin(dropin, key, remove=watch.entry_name(item))
    _cfg, problems = config.load(paths, with_user=False)
    if config.errors(problems):
        _report(problems)
        if before is None:
            dropin.unlink()
        else:
            dropin.write_text(before)
        raise CommandError(f"not changed: {dropin} would be invalid (see above)")
    return dropin


def cmd_files_edit(
    paths: Paths, key: str, item: config.Exclude, argv: list[str], *, add: bool
) -> int:
    """files exclude/unexclude/block/unblock: edit 50-local.toml, then apply."""
    if add and (err := config.ENTRY_CHECKS[key](item)):
        raise CommandError(err)
    if not env.is_root():
        _sudo_self(argv)
        return 0
    dropin = _edit_local(paths, key, [item], add=add)
    what = describe_files_entry(item) if add else f"'{watch.entry_name(item)}'"
    print(f"{'added' if add else 'removed'} {key} {what} in {dropin}")
    return cmd_apply(paths, None)


def cmd_observe(
    paths: Paths,
    components: list[str],
    grafana: dict[str, str | int],
    argv: list[str],
    *,
    add: bool,
) -> int:
    """observe enable/disable: edit 50-local.toml, then apply."""
    for key, value in grafana.items():
        if err := config.value_error(key, config.SCHEMA[key], value):
            raise CommandError(err)
    missing = [fix for ok, _, fix in observe_packages(components) if not ok] if add else []
    if missing:
        raise CommandError(f"packages are missing, run: {' && '.join(missing)}")
    if not env.is_root():
        _sudo_self(argv)
        return 0
    dropin = _edit_local(paths, "observe.components", components, add=add)
    for key, value in grafana.items():
        config.edit_dropin(dropin, key, value=value)
    print(f"{'enabled' if add else 'disabled'} {', '.join(components)} in {dropin}")
    cmd_apply(paths, None)
    if add and "grafana" in components and env.has_systemd():
        cfg = _load(paths, with_user=False)
        url = f"http://{cfg.observe_grafana_host}:{cfg.observe_grafana_port}"
        print(f"waiting for Grafana at {url} (up to {GRAFANA_WAIT} s)", flush=True)
        if not observe.grafana_healthy(
            cfg.observe_grafana_host, cfg.observe_grafana_port, GRAFANA_WAIT
        ):
            raise CommandError(
                "enabled, but Grafana doesn't answer yet: journalctl -u spicealert-grafana"
            )
        print("Grafana is up")
    return 0


def cmd_install(paths: Paths, engine: str, argv: list[str]) -> int:
    """Install a file engine, make it the configured one, and apply."""
    if not env.is_root():
        _sudo_self(argv)
        return 0
    _load(paths, with_user=False)  # refuse before downloading anything if config is broken
    try:
        done = install.install_falco(paths) if engine == "falco" else install.install_tetragon()
    except install.InstallError as e:
        raise CommandError(str(e)) from e
    for msg in done:
        print(msg)
    config.edit_dropin(config.local_dropin(paths, user=False), "files.engine", value=engine)
    print(f"files.engine set to {engine}")
    return cmd_apply(paths, None)


# --- plugins -----------------------------------------------------------------------------


def cmd_update(paths: Paths) -> int:
    _require_root("update")
    cfg = _load(paths, with_user=False)
    available = config.plugins(paths, "sources")
    failed, summary = [], {}
    for name in cfg.sources:
        result = plugins.run(available[name], paths.state)
        lists = plugins.clean(result.stdout.splitlines()) if result.ok else None
        if lists is None or not (lists.domains or lists.ips or lists.nets):
            reason = result.error or "no usable entries"
            notify.journal("warning", f"source {name} failed, keeping previous list: {reason}")
            failed.append(name)
            continue
        summary[name] = plugins.write_lists(paths.lists_dir, name, lists)
    plugins.remove_stale_lists(paths.lists_dir, cfg.sources)
    state = {"time": int(time.time()), "sources": summary, "failed": failed}
    (paths.state / "last-update.json").write_text(json.dumps(state, indent=2) + "\n")
    for name, counts in summary.items():
        print(name, " ".join(f"{k}={v}" for k, v in counts.items()))
    return 1 if failed else 0


def cmd_analyze(paths: Paths) -> int:
    _require_root("analyze")
    cfg = _load(paths, with_user=False)
    parse_net = partial(journal.parse_csv, default_action=opensnitch.DAEMON_ACTION[cfg.mode])
    parsers: dict[str, journal.Parser] = {journal.IDENTIFIER: parse_net, **files.parsers()}
    new = journal.read_new(paths.state / "journal.cursor", parsers)
    events = [e for e in new if not files.is_routine(e)]
    if not events or not cfg.analyzers:
        return 0
    mapping = containers.ip_map() if cfg.forward_interfaces else {}
    net = containers.annotate([e for e in events if e["kind"] == "net"], mapping)
    stdin = plugins.events_jsonl(net + [e for e in events if e["kind"] != "net"])
    available = config.plugins(paths, "analyzers")
    findings: list[plugins.Finding] = []
    for name in cfg.analyzers:
        result = plugins.run(available[name], paths.state, stdin=stdin)
        if not result.ok:
            notify.journal("warning", f"analyzer {name} failed: {result.error}")
        findings += plugins.parse_findings(name, result.stdout)
    for i, f in enumerate(dict.fromkeys(findings)):
        notify.journal(f.severity, f"[{f.plugin}] {f.message}")
        if i < MAX_DESKTOP_PER_RUN:
            notify.desktop(paths, cfg.notify_users, f.severity, f.message)
            notify.apprise(paths, f.severity, f.message)
        elif i == MAX_DESKTOP_PER_RUN:
            more = f"{len(findings) - i} more findings: journalctl -t spicealert"
            notify.desktop(paths, cfg.notify_users, "warning", more)
            notify.apprise(paths, "warning", more)
    return 0


# --- inspection --------------------------------------------------------------------------


SNOOZE_UNITS = {"m": 60, "h": 3600, "d": 86400}


def _refuse_sudo(what: str) -> None:
    if os.environ.get("SUDO_USER"):
        raise CommandError(f"run '{what}' without sudo: it changes your own notifications")


def _local_time(stamp: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(stamp))


def cmd_snooze(duration: str) -> int:
    _refuse_sudo("spicealert snooze")
    m = re.fullmatch(r"([1-9][0-9]{0,3})([mhd])", duration)
    if not m:
        raise CommandError(f"'{duration}' is not a duration (e.g. 30m, 2h or 1d)")
    until = int(time.time()) + int(m[1]) * SNOOZE_UNITS[m[2]]
    config.edit_dropin(config.snooze_dropin(), "snooze_until", value=until)
    print(f"desktop notifications paused until {_local_time(until)} (spicealert unsnooze)")
    print("alerts are still logged: journalctl -t spicealert")
    return 0


def cmd_unsnooze() -> int:
    _refuse_sudo("spicealert unsnooze")
    config.snooze_dropin().unlink(missing_ok=True)
    print("desktop notifications are no longer snoozed")
    return 0


def cmd_status(paths: Paths) -> int:
    cfg, problems = config.load(paths)
    sysd = env.has_systemd()
    print(f"daemon:      {'active' if sysd and opensnitch.daemon_active() else 'NOT active'}")
    print(f"mode:        {cfg.mode}")
    print(f"exclusions:  {', '.join(map(describe_exclude, cfg.exclude)) or '-'}")
    print(f"yours only:  {', '.join(map(describe_exclude, cfg.user_exclude)) or '-'}")
    for kind in rules.LIST_KINDS:
        lists = sorted((paths.lists_dir / kind).glob("*.txt"))
        n = sum(f.read_text().count("\n") for f in lists)
        print(f"{kind + ':':<12} {n} entries from {len(lists)} source(s)")
    try:
        last = json.loads((paths.state / "last-update.json").read_text())
        stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(last["time"]))
        failed = f" (failed: {', '.join(last['failed'])})" if last["failed"] else ""
        print(f"last update: {stamp}{failed}")
    except (OSError, ValueError, KeyError):
        print("last update: never (run: sudo spicealert update)")
    print(f"files:       engine {files.resolve(cfg)}, watching {', '.join(cfg.files_watch) or '-'}")
    print(f"trusted:     {', '.join(map(describe_files_entry, cfg.files_exclude)) or '-'}")
    print(f"blocked:     {', '.join(map(describe_files_entry, cfg.files_block)) or '-'}")
    print(f"observe:     {', '.join(cfg.observe_components) or '-'}")
    snoozed = cfg.snooze_until > time.time()
    print(f"snoozed:     {f'until {_local_time(cfg.snooze_until)}' if snoozed else '-'}")
    if config.errors(problems):
        print("config:      INVALID (run: spicealert validate)")
    return 0


def doctor_checks(paths: Paths) -> list[tuple[bool | None, str, str]]:
    """(ok, check, fix). ok=None means a warning."""
    wsl = env.is_wsl(paths)
    install = env.INSTALL[env.package_manager()]
    checks: list[tuple[bool | None, str, str]] = []
    checks.append(
        (
            env.has_systemd(),
            "systemd is running",
            "WSL: add '[boot]\\nsystemd=true' to /etc/wsl.conf, then 'wsl --shutdown'"
            if wsl
            else "spicealert needs systemd",
        )
    )
    checks.append(
        (
            env.has_nfqueue(),
            "kernel has NFQUEUE (nfnetlink_queue)",
            "OpenSnitch cannot intercept without it; on WSL this needs a custom kernel",
        )
    )
    kp = env.has_kprobes()
    checks.append(
        (
            True if kp else None,  # never fatal: OpenSnitch can use /proc instead
            "eBPF/kprobes available",
            "OpenSnitch falls back to /proc monitoring (spicealert forces it on WSL)",
        )
    )
    checks.append(
        (
            bool(env.which("opensnitchd")),
            "opensnitch is installed",
            {
                "apt-get": "sudo apt-get install opensnitch python3-opensnitch-ui",
                "dnf": "install the RPMs from https://github.com/evilsocket/opensnitch/releases",
                "pacman": "sudo pacman -S opensnitch",
            }[env.package_manager()],
        )
    )
    if env.has_systemd():
        checks.append(
            (
                opensnitch.daemon_active(),
                "opensnitch service is active",
                "sudo systemctl enable --now opensnitch"
                + ("d" if env.package_manager() == "pacman" else ""),  # Arch's unit name
            )
        )
    cfg_now = config.load(paths)[0]
    if cfg_now.forward_interfaces:
        try:
            firewall = json.loads(paths.daemon_config.read_text()).get("Firewall", "nftables")
        except (OSError, ValueError):
            firewall = "unknown"
        checks.append(
            (
                firewall == "nftables" and paths.system_fw.exists(),
                "container/VM traffic is intercepted (nftables system firewall)",
                f'set "Firewall": "nftables" in {paths.daemon_config} and keep '
                f"{paths.system_fw}; or set net.forward_interfaces = [] to monitor only this host",
            )
        )
    checks += files_checks(cfg_now)
    checks += observe_checks(cfg_now)
    apprise_cfg = notify.apprise_config(paths)
    if apprise_cfg.exists():
        checks.append((bool(env.which("apprise")), "apprise is installed", f"{install} apprise"))
        checks.append(
            (
                None if apprise_cfg.stat().st_mode & 0o077 else True,
                f"{apprise_cfg} is private (it holds tokens)",
                f"sudo chmod 600 {apprise_cfg}",
            )
        )
    problems = config.load(paths)[1]
    checks.append((not config.errors(problems), "configuration is valid", "spicealert validate"))
    settings = opensnitch.ui_settings_path(Path.home())
    checks.append(
        (
            settings.exists() and "default_action" in settings.read_text(),
            "UI settings initialised (spicealert user-init)",
            "spicealert user-init",
        )
    )
    if wsl:
        checks.append(
            (
                env.has_wslg(),
                "WSLg available for the UI",
                "update WSL ('wsl --update') on Windows 11",
            )
        )
    return checks


def files_checks(cfg: Config) -> list[tuple[bool | None, str, str]]:
    engine = files.resolve(cfg)
    if engine == "none":
        none_ok = None if cfg.files_engine == "auto" else True  # warn only when not chosen
        easiest = "tetragon" if env.package_manager() == "pacman" else "falco"
        return [(none_ok, "a file-access engine is in use", f"sudo spicealert install {easiest}")]
    checks: list[tuple[bool | None, str, str]] = [
        (env.has_btf(), "kernel has BTF (/sys/kernel/btf/vmlinux)", f"{engine} needs a BTF kernel"),
        (files.installed(engine), f"{engine} is installed", f"sudo spicealert install {engine}"),
    ]
    if env.has_systemd() and files.installed(engine):
        checks.append((files.active(engine), f"{engine} service is active", files.FIX[engine]))
    if engine == "tetragon" and cfg.files_block:
        checks.append(
            (
                env.kernel_option("CONFIG_BPF_KPROBE_OVERRIDE") is not False,
                "kernel can block file access (CONFIG_BPF_KPROBE_OVERRIDE)",
                "this kernel can only alert on files.block entries",
            )
        )
    return checks


def observe_packages(comps: list[str]) -> list[tuple[bool | None, str, str]]:
    install = env.INSTALL[env.package_manager()]
    checks: list[tuple[bool | None, str, str]] = [
        (bool(env.which("podman")), "podman is installed", f"{install} podman"),
        (bool(env.which("nft")), "nft is installed", f"{install} nftables"),
    ]
    if "victorialogs" in comps:
        checks.append(
            (
                observe.journal_upload_installed(),
                "systemd-journal-upload is installed",
                f"{install} systemd-journal-remote",
            )
        )
    return checks


def observe_checks(cfg: Config) -> list[tuple[bool | None, str, str]]:
    comps = cfg.observe_components
    if not comps:
        return []
    checks = observe_packages(comps)
    if env.has_systemd():
        for unit, ok in observe.active(comps).items():
            checks.append((ok, f"{unit} is active", f"journalctl -u {unit}"))
    if "grafana" in comps:
        host, port = cfg.observe_grafana_host, cfg.observe_grafana_port
        checks.append(
            (
                observe.grafana_healthy(host, port),
                f"Grafana answers at http://{host}:{port}",
                "journalctl -u spicealert-grafana",
            )
        )
    return checks


def cmd_doctor(paths: Paths) -> int:
    failed = False
    for ok, check, fix in doctor_checks(paths):
        mark = {True: "ok  ", False: "FAIL", None: "warn"}[ok]
        print(f"[{mark}] {check}" + ("" if ok else f"\n       fix: {fix}"))
        failed |= ok is False
    return 1 if failed else 0


# --- completion --------------------------------------------------------------------------


def completion_script(shell: str) -> str:
    return (resources.files("spicealert") / "completions" / SHELLS[shell]).read_text()


def cmd_autocomplete(shell: str) -> int:
    print(completion_script(shell), end="")
    return 0


def external_commands() -> list[str]:
    found = set()
    for d in os.environ.get("PATH", "").split(os.pathsep):
        for f in Path(d or ".").glob("spicealert-*"):
            if os.access(f, os.X_OK):
                found.add(f.name.removeprefix("spicealert-"))
    return sorted(found)


def complete_words(paths: Paths, kind: str, builtin: list[str]) -> list[str]:
    match kind:
        case "commands":
            return sorted(set(builtin) | set(external_commands()))
        case "presets":
            return sorted(config.presets(paths))
        case "sources" | "analyzers":
            return sorted(config.plugins(paths, kind))
        case "net":
            return ["exclude", "unexclude", "mode"]
        case "files":
            return ["exclude", "unexclude", "block", "unblock"]
        case "observe":
            return ["enable", "disable"]
        case "components":
            return list(observe.COMPONENTS)
        case "watch" | "readers":
            return sorted(config.presets(paths, kind))
        case "files-excluded" | "files-blocked":
            cfg, _ = config.load(paths)
            entries = cfg.files_exclude if kind == "files-excluded" else cfg.files_block
            return sorted({watch.entry_name(i) for i in entries})
        case "modes":
            return list(config.MODES)
        case "shells":
            return list(SHELLS)
        case "excluded":
            cfg, _ = config.load(paths)
            return sorted({config.program_of(i) for i in [*cfg.exclude, *cfg.user_exclude]})
    return []
