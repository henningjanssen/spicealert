"""Filesystem locations and host environment probes.

Every path can be overridden through an environment variable, so tests and a
git checkout can run spicealert unprivileged against a temporary tree.
"""

from __future__ import annotations

import os
import pwd
import shutil
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Paths:
    etc: Path  # /etc/spicealert: admin config, conf.d, own plugins and presets
    share: Path  # /usr/share/spicealert: shipped defaults, presets, plugins
    state: Path  # /var/lib/spicealert: generated lists, cursors, plugin state
    opensnitch_etc: Path  # /etc/opensnitchd
    osrelease: Path
    run_user: Path  # /run/user: per-user session buses
    falco_etc: Path  # /etc/falco
    tetragon_etc: Path  # /etc/tetragon
    apt_sources: Path  # /etc/apt/sources.list.d, for `install falco`
    yum_repos: Path  # /etc/yum.repos.d, the same on Fedora
    keyrings: Path  # /usr/share/keyrings
    quadlet_dir: Path  # /etc/containers/systemd, for the optional log stack
    systemd_etc: Path  # /etc/systemd: journal-upload drop-ins

    @classmethod
    def from_env(cls) -> Paths:
        e = os.environ.get
        return cls(
            etc=Path(e("SPICEALERT_ETC", "/etc/spicealert")),
            share=Path(e("SPICEALERT_SHARE", "/usr/share/spicealert")),
            state=Path(e("SPICEALERT_STATE_DIR", "/var/lib/spicealert")),
            opensnitch_etc=Path(e("OPENSNITCH_ETC", "/etc/opensnitchd")),
            osrelease=Path(e("OSRELEASE_FILE", "/proc/sys/kernel/osrelease")),
            run_user=Path(e("SPICEALERT_RUN_USER", "/run/user")),
            falco_etc=Path(e("FALCO_ETC", "/etc/falco")),
            tetragon_etc=Path(e("TETRAGON_ETC", "/etc/tetragon")),
            apt_sources=Path(e("SPICEALERT_APT_SOURCES", "/etc/apt/sources.list.d")),
            yum_repos=Path(e("SPICEALERT_YUM_REPOS", "/etc/yum.repos.d")),
            keyrings=Path(e("SPICEALERT_KEYRINGS", "/usr/share/keyrings")),
            quadlet_dir=Path(e("SPICEALERT_QUADLET_DIR", "/etc/containers/systemd")),
            systemd_etc=Path(e("SPICEALERT_SYSTEMD_ETC", "/etc/systemd")),
        )

    @property
    def rules_dir(self) -> Path:
        return self.opensnitch_etc / "rules"

    @property
    def daemon_config(self) -> Path:
        return self.opensnitch_etc / "default-config.json"

    @property
    def system_fw(self) -> Path:
        return self.opensnitch_etc / "system-fw.json"

    @property
    def lists_dir(self) -> Path:
        return self.state / "lists"


def user_config_dir(uid: int | None = None) -> Path:
    """The spicealert XDG config dir of `uid` (default: the calling user)."""
    if uid is None or uid == os.getuid():
        base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
        return Path(base) / "spicealert"
    # shortcut: other users' XDG_CONFIG_HOME is unknowable from here, assume the default
    return Path(pwd.getpwuid(uid).pw_dir) / ".config" / "spicealert"


def is_root() -> bool:
    return os.geteuid() == 0


def is_wsl(paths: Paths) -> bool:
    try:
        return "microsoft" in paths.osrelease.read_text().lower()
    except OSError:
        return False


def has_systemd() -> bool:
    return Path("/run/systemd/system").is_dir()


def has_nfqueue() -> bool:
    """True if the kernel has NFQUEUE (built in, loaded, or loadable)."""
    if Path("/sys/module/nfnetlink_queue").exists():
        return True
    release = os.uname().release
    for ext in ("ko", "ko.zst", "ko.xz"):
        found = Path(f"/lib/modules/{release}/kernel/net/netfilter").glob(f"nfnetlink_queue.{ext}")
        if any(found):
            return True
    return False


def has_kprobes() -> bool | None:
    """eBPF process monitoring needs kprobes. None means: can't tell without root."""
    for p in (Path("/sys/kernel/tracing"), Path("/sys/kernel/debug/tracing")):
        try:
            if (p / "kprobe_events").exists():
                return True
        except PermissionError:
            return None
    return None if not is_root() else False


def has_btf() -> bool:
    """Falco's modern eBPF probe and Tetragon need the kernel's BTF type info."""
    return Path("/sys/kernel/btf/vmlinux").exists()


def kernel_option(name: str) -> bool | None:
    """Is CONFIG_<x> built in or a module? None when the kernel config can't be read."""
    path = Path(os.environ.get("KERNEL_CONFIG", f"/boot/config-{os.uname().release}"))
    try:
        text = path.read_text()
    except OSError:
        return None
    return f"\n{name}=y" in f"\n{text}" or f"\n{name}=m" in f"\n{text}"


def has_wslg() -> bool:
    return Path("/mnt/wslg").is_dir() or bool(os.environ.get("WAYLAND_DISPLAY"))


def which(cmd: str) -> str | None:
    return shutil.which(cmd)


INSTALL = {"apt-get": "sudo apt-get install", "dnf": "sudo dnf install", "pacman": "sudo pacman -S"}


def package_manager() -> str:
    return next((pm for pm in INSTALL if which(pm)), "apt-get")


def write_if_changed(path: Path, text: str) -> bool:
    """Atomic write (dotfile temp + rename; daemons ignore dotfiles); False if unchanged."""
    try:
        if path.read_text() == text:
            return False
    except FileNotFoundError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(text)
    tmp.replace(path)
    return True
