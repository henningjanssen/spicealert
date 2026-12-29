"""`spicealert install falco|tetragon`: fetch an engine that isn't in the distro's archive.

Falco comes from its signed apt or rpm repo; the signing key must match a pinned fingerprint.
Tetragon comes from a GitHub release tarball, checked against pinned SHA-256 digests
(its license keeps it out of our packages, ADR 0014).
"""

from __future__ import annotations

import hashlib
import platform
import subprocess
import tarfile
import tempfile
from pathlib import Path

from spicealert.env import Paths, package_manager, write_if_changed

FALCO_KEY_URL = "https://falco.org/repo/falcosecurity-packages.asc"
FALCO_KEY_FINGERPRINT = "478B2FBBC75F4237B731DA4365106822B35B1B1F"  # created 2025-12-11
FALCO_KEYRING = "falco-archive-keyring.gpg"
FALCO_LIST = "falcosecurity.list"
FALCO_REPO = "https://download.falco.org/packages/deb stable main"
FALCO_RPM_KEY = "falcosecurity-packages.asc"  # rpm wants the key armored
FALCO_RPM_REPO = """\
[falcosecurity-rpm]
name=falcosecurity-rpm
baseurl=https://download.falco.org/packages/rpm
gpgcheck=1
gpgkey=file://{key}
"""
FALCO_SERVICE = "falco-modern-bpf.service"

# renovate: datasource=github-releases depName=cilium/tetragon
TETRAGON_VERSION = "1.8.0"
# Bump together with the version: `just tetragon-digests`.
TETRAGON_SHA256 = {
    "amd64": "e88691c5f05a2a61aba58974a080603050b924c7f13ecc06f3d05172feb05f59",
    "arm64": "f894ff7fc0fe1d7c778bee183fd6710b4b70fc3269ce06994e8637c485c1f2af",
}
TETRAGON_URL = (
    "https://github.com/cilium/tetragon/releases/download/v{v}/tetragon-v{v}-{arch}.tar.gz"
)
ARCH = {"x86_64": "amd64", "aarch64": "arm64"}


class InstallError(Exception):
    pass


def _run(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
    r = subprocess.run(cmd, text=True, capture_output=True, check=False, **kw)  # type: ignore[call-overload]
    if r.returncode != 0:
        raise InstallError(f"{' '.join(cmd[:3])} failed: {r.stderr.strip()[-500:]}")
    return r  # type: ignore[no-any-return]


def download(url: str, dest: Path) -> None:
    _run(["curl", "-fsSL", "--proto", "=https", "--retry", "2", "-o", str(dest), url])


def key_fingerprints(key: Path) -> list[str]:
    out = _run(["gpg", "--show-keys", "--with-colons", str(key)]).stdout
    return [line.split(":")[9] for line in out.splitlines() if line.startswith("fpr:")]


def install_falco(paths: Paths) -> list[str]:
    """Add Falco's apt or rpm repo (pinned key) and install it with the modern eBPF probe."""
    manager = package_manager()
    if manager == "pacman":
        raise InstallError(
            "Falco has no Arch repository; run 'spicealert install tetragon', or install "
            "falco yourself (e.g. from the AUR) and spicealert will use it"
        )
    with tempfile.TemporaryDirectory() as tmp:
        key = Path(tmp) / "falco.asc"
        download(FALCO_KEY_URL, key)
        if key_fingerprints(key)[:1] != [FALCO_KEY_FINGERPRINT]:
            raise InstallError(
                f"Falco's signing key at {FALCO_KEY_URL} is not {FALCO_KEY_FINGERPRINT}; "
                "refusing to trust it (a new key needs a spicealert update)"
            )
        keyring = paths.keyrings / (FALCO_RPM_KEY if manager == "dnf" else FALCO_KEYRING)
        keyring.parent.mkdir(parents=True, exist_ok=True)
        if manager == "dnf":
            write_if_changed(keyring, key.read_text())
        else:
            _run(["gpg", "--batch", "--yes", "--dearmor", "-o", str(keyring), str(key)])
    if manager == "dnf":
        repo = FALCO_RPM_REPO.format(key=keyring)
        write_if_changed(paths.yum_repos / "falcosecurity.repo", repo)
    else:
        line = f"deb [signed-by={keyring}] {FALCO_REPO}\n"
        write_if_changed(paths.apt_sources / FALCO_LIST, line)
        _run(["apt-get", "update"])
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "DEBIAN_FRONTEND": "noninteractive"}
    env |= {"FALCO_FRONTEND": "noninteractive", "FALCO_DRIVER_CHOICE": "modern_ebpf"}
    _run([manager, "install", "-y", "falco"], env=env)
    _run(["systemctl", "enable", "--now", FALCO_SERVICE])
    return [f"installed falco from download.falco.org, {FALCO_SERVICE} enabled"]


def _arch() -> str:
    machine = platform.machine()
    if machine not in ARCH:
        raise InstallError(f"Tetragon has no release for {machine}")
    return ARCH[machine]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def install_tetragon() -> list[str]:
    """Download the pinned release, verify it, and run its own install.sh."""
    arch = _arch()
    url = TETRAGON_URL.format(v=TETRAGON_VERSION, arch=arch)
    with tempfile.TemporaryDirectory() as tmp:
        tarball = Path(tmp) / url.rsplit("/", 1)[1]
        download(url, tarball)
        if (got := sha256(tarball)) != TETRAGON_SHA256[arch]:
            raise InstallError(f"{tarball.name}: sha256 {got} is not the pinned digest")
        with tarfile.open(tarball) as tar:
            tar.extractall(tmp, filter="data")  # data filter: no absolute paths, links out, devices
        top = Path(tmp) / f"tetragon-v{TETRAGON_VERSION}-{arch}"
        if not (top / "install.sh").is_file():
            raise InstallError(f"{tarball.name} has no install.sh")
        _run(["/bin/sh", "./install.sh"], cwd=top)
    return [f"installed tetragon {TETRAGON_VERSION} ({arch}) to /usr/local"]
