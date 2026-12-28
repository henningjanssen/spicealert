"""Sensitive-file monitoring: pick the engine, sync its files, parse its events."""

from __future__ import annotations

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
    if event["process"] == "/usr/bin/pkexec":  # Falco's own rule; PAM reads its config
        return event["path"].startswith("/etc/pam.d/") and not event["rule"].startswith(
            "spicealert-"
        )
    if event["process"] == "/usr/bin/perl" and event["path"] == "/etc/shadow":
        return program.arguments(event)[:1] in DEBCONF_SCRIPTS
    return False


def parsers() -> dict[str, journal.Parser]:
    return {falco.IDENTIFIER: falco.parse, tetragon.IDENTIFIER: tetragon.parse}
