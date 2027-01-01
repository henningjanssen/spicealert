"""Sensitive-file monitoring: pick the engine, sync its files, parse its events."""

from __future__ import annotations

import re
from typing import Any

from spicealert import config, env, falco, journal, program, tetragon, watch
from spicealert.config import Config
from spicealert.env import Paths

ENGINES = ("falco", "tetragon")
FIX = {
    "falco": "sudo systemctl enable --now falco-modern-bpf.service",
    "tetragon": "sudo systemctl enable --now tetragon.service",
}

# Perl scripts that look up the current user (Debconf/Config.pm), which reads /etc/shadow.
DEBCONF_SCRIPTS = (
    ["/usr/sbin/dpkg-preconfigure"],
    ["/usr/sbin/dpkg-reconfigure"],
    ["/usr/share/debconf/frontend"],
)
PAM_READERS = (
    "/usr/bin/pkexec",
    "/usr/libexec/gdm-session-worker",
    "/usr/lib/gdm-session-worker",  # Arch
)
# Trusted for /etc/shadow by the login preset, but not by Falco's own rule.
SHADOW_READERS = (
    "/usr/bin/systemd-sysusers",
    "/usr/libexec/gdm-session-worker",
    "/usr/lib/gdm-session-worker",  # Arch
)
# snapd runs its tools from the distribution package or from the snapd snap.
SNAPD_DIR = r"(/snap/snapd/[^/]+)?/usr/lib(exec)?/snapd/"
SNAP_ETC = ("/etc/shadow", "/etc/sudoers", "/etc/pam.conf")
COPY = ("/usr/bin/cp", "/usr/bin/gnucp", "/usr/lib/cargo/bin/coreutils/cp")
PACKAGE_SCRIPTS = ("/usr/bin/dash /var/lib/dpkg/info/", "/usr/bin/bash /var/lib/dpkg/info/")
DRACUT = "/usr/bin/dracut"
LYNIS = "/usr/sbin/lynis"
LYNIS_LOGS = ("/var/log/lynis.log", "/var/log/lynis-report.dat")
LYNIS_TOOLS = ("/usr/bin/cat", "/usr/lib/cargo/bin/coreutils/cat", "/usr/bin/grep")


def installed(engine: str) -> bool:
    return env.which(engine) is not None


def active(engine: str) -> bool:
    return {"falco": falco.active, "tetragon": tetragon.active}[engine]()


def resolve(cfg: Config) -> str:
    """The engine in use: the configured one, or for "auto" the first one installed."""
    if cfg.files_engine != "auto":
        return cfg.files_engine
    return next((e for e in ENGINES if installed(e)), "none")


def rules(cfg: Config, paths: Paths) -> list[watch.Rule]:
    return watch.rules(cfg, config.presets(paths, "watch"), config.presets(paths, "readers"))


def apply(cfg: Config, paths: Paths) -> tuple[str, list[str]]:
    """Write the chosen engine's files and remove the others'. Returns the engine and
    what happened, one message per change or warning."""
    engine = resolve(cfg)
    done: list[str] = []
    if engine != "falco" and falco.remove(paths.falco_etc):
        done.append(f"removed spicealert files from {paths.falco_etc}")
    if engine != "tetragon" and tetragon.remove(paths.tetragon_etc):
        done.append(f"removed spicealert files from {paths.tetragon_etc}")
        _restart_tetragon()
    file_rules = rules(cfg, paths) if engine != "none" else []
    if engine == "falco" and falco.sync(paths.falco_etc, file_rules):
        done.append(f"updated {paths.falco_etc / falco.RULES_FILE}")
    if engine == "tetragon":
        override = env.kernel_option("CONFIG_BPF_KPROBE_OVERRIDE") is not False
        if not override and any(r.block for r in file_rules):
            done.append("warning: kernel lacks CONFIG_BPF_KPROBE_OVERRIDE, blocks only alert")
        if tetragon.sync(paths.tetragon_etc, file_rules, override=override):
            done.append(f"updated {paths.tetragon_etc / tetragon.POLICY_DIR}")
            _restart_tetragon()
    if env.has_systemd():
        tetragon.events_service(engine == "tetragon" and installed("tetragon"))
    if engine != "none" and not installed(engine):
        done.append(f"warning: {engine} is not installed (sudo spicealert install {engine})")
    return engine, done


def _restart_tetragon() -> None:
    if env.has_systemd() and installed("tetragon"):
        tetragon.restart()


def is_routine(event: dict[str, Any]) -> bool:
    """File access that is normal on every Ubuntu machine but that neither engine can
    exclude for us (docs/files.md, ADR 0020). Never hides a files.block hit."""
    if event["kind"] != "file" or event["rule"].startswith("spicealert-block-"):
        return False
    process, path = event["process"], event["path"]
    args = program.arguments(event)
    parent: str = (event.get("parents") or [""])[0]
    falco_rule = not event["rule"].startswith("spicealert-")
    if falco_rule and process in SHADOW_READERS and path == "/etc/shadow":
        return True
    if process in PAM_READERS:  # Falco's own rule; PAM reads its config
        return falco_rule and path.startswith("/etc/pam.d/")
    if re.fullmatch(SNAPD_DIR + "snap-update-ns", process):  # rebuilds /etc for a snap
        return falco_rule and path in SNAP_ETC
    if process in COPY and re.fullmatch(SNAPD_DIR + "snapd", parent):  # refresh: old data to new
        return len(args) == 3 and args[0] == "-av" and path.startswith(f"{args[1]}/")
    if process == "/usr/bin/perl" and path == "/etc/shadow":
        adduser = args[:2] == ["-T", "/usr/sbin/adduser"] and parent.startswith(PACKAGE_SCRIPTS)
        return adduser or args[:1] in DEBCONF_SCRIPTS
    if process == "/usr/bin/dash" and path in LYNIS_LOGS:
        return falco_rule and args[:1] == [LYNIS]
    if process == "/usr/bin/grep" and args == ["^root:", "/etc/shadow"]:  # building an initramfs
        by_name = falco_rule and event.get("parent_name") == "dracut"
        if path == "/etc/shadow" and (by_name or parent == f"/usr/bin/bash {DRACUT}"):
            return True
    if process in LYNIS_TOOLS:
        if falco_rule:  # these alerts carry only the parent's name, not its path
            pam = path == "/etc/pam.conf" or path.startswith("/etc/pam.d/")
            return event.get("parent_name") == "lynis" and (pam or path == "/etc/shadow")
        return path == "/etc/shadow" and parent == f"/usr/bin/dash {LYNIS}"
    return False


def parsers() -> dict[str, journal.Parser]:
    return {falco.IDENTIFIER: falco.parse, tetragon.IDENTIFIER: tetragon.parse}
