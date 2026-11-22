"""Sensitive-file monitoring: pick the engine, sync its files, parse its events."""

from __future__ import annotations

from spicealert import config, env, falco, journal, watch
from spicealert.config import Config
from spicealert.env import Paths

ENGINES = ("falco",)
FIX = {"falco": "sudo systemctl enable --now falco-modern-bpf.service"}


def installed(engine: str) -> bool:
    return env.which(engine) is not None


def active(engine: str) -> bool:
    return falco.active() if engine == "falco" else False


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
    if engine == "falco" and falco.sync(paths.falco_etc, rules(cfg, paths)):
        done.append(f"updated {paths.falco_etc / falco.RULES_FILE}")
    if engine != "none" and not installed(engine):
        done.append(f"warning: {engine} is not installed (sudo spicealert install {engine})")
    return engine, done


def parsers() -> dict[str, journal.Parser]:
    return {falco.IDENTIFIER: falco.parse}
