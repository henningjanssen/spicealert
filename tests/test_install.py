from __future__ import annotations

import io
import platform
import shutil
import subprocess
import tarfile
from pathlib import Path
from typing import Any

import pytest
from conftest import write

from spicealert import cli, config, env, install
from spicealert.env import Paths


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    """Record commands instead of running them; gpg reports the pinned fingerprint."""
    seen: list[list[str]] = []

    def fake(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        seen.append(cmd)
        out = (
            f"pub:-:4096\nfpr:::::::::{install.FALCO_KEY_FINGERPRINT}:\n"
            if "--show-keys" in cmd
            else ""
        )
        return subprocess.CompletedProcess(cmd, 0, out, "")

    monkeypatch.setattr(install, "_run", fake)
    monkeypatch.setattr(install, "download", lambda _url, dest: dest.write_text("key"))
    return seen


def test_install_falco(paths: Paths, calls: list[list[str]]) -> None:
    install.install_falco(paths)
    line = (paths.apt_sources / install.FALCO_LIST).read_text()
    assert (
        line == f"deb [signed-by={paths.keyrings / install.FALCO_KEYRING}] {install.FALCO_REPO}\n"
    )
    assert ["apt-get", "install", "-y", "falco"] in calls
    assert calls[-1] == ["systemctl", "enable", "--now", install.FALCO_SERVICE]


def test_install_falco_with_dnf(
    paths: Paths, monkeypatch: pytest.MonkeyPatch, calls: list[list[str]]
) -> None:
    monkeypatch.setattr(env, "which", lambda c: "/usr/bin/dnf" if c == "dnf" else None)
    install.install_falco(paths)
    key = paths.keyrings / install.FALCO_RPM_KEY
    assert key.read_text() == "key"
    repo = (paths.yum_repos / "falcosecurity.repo").read_text()
    assert f"gpgcheck=1\ngpgkey=file://{key}\n" in repo
    assert ["dnf", "install", "-y", "falco"] in calls
    assert not any("apt-get" in c for c in calls)


def test_install_falco_refuses_on_arch(
    paths: Paths, monkeypatch: pytest.MonkeyPatch, calls: list[list[str]]
) -> None:
    monkeypatch.setattr(env, "which", lambda c: "/usr/bin/pacman" if c == "pacman" else None)
    with pytest.raises(install.InstallError, match="install tetragon"):
        install.install_falco(paths)
    assert calls == []


def test_install_falco_refuses_unknown_key(
    paths: Paths, monkeypatch: pytest.MonkeyPatch, calls: list[list[str]]
) -> None:
    monkeypatch.setattr(install, "key_fingerprints", lambda _k: ["DEADBEEF"])
    with pytest.raises(install.InstallError, match="refusing to trust"):
        install.install_falco(paths)
    assert not (paths.apt_sources / install.FALCO_LIST).exists()
    assert not any("apt-get" in c for c in calls)


def _tarball(path: Path, *, with_install: bool = True) -> Path:
    top = f"tetragon-v{install.TETRAGON_VERSION}-amd64"
    with tarfile.open(path, "w:gz") as tar:
        if with_install:
            data = b"#!/bin/sh\necho installed\n"
            info = tarfile.TarInfo(f"{top}/install.sh")
            info.size, info.mode = len(data), 0o755
            tar.addfile(info, io.BytesIO(data))
        else:
            tar.addfile(tarfile.TarInfo(f"{top}/README"), io.BytesIO(b""))
    return path


@pytest.mark.parametrize("with_install", [True, False])
def test_install_tetragon(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, calls: list[list[str]], with_install: bool
) -> None:
    src = _tarball(tmp_path / "t.tar.gz", with_install=with_install)
    monkeypatch.setattr(platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(install, "download", lambda _url, dest: shutil.copy(src, dest))
    monkeypatch.setitem(install.TETRAGON_SHA256, "amd64", install.sha256(src))
    if not with_install:
        with pytest.raises(install.InstallError, match=r"no install\.sh"):
            install.install_tetragon()
        return
    install.install_tetragon()
    assert calls == [["/bin/sh", "./install.sh"]]


def test_install_tetragon_checks_digest_and_arch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, calls: list[list[str]]
) -> None:
    src = _tarball(tmp_path / "t.tar.gz")
    monkeypatch.setattr(install, "download", lambda _url, dest: shutil.copy(src, dest))
    monkeypatch.setattr(platform, "machine", lambda: "x86_64")
    with pytest.raises(install.InstallError, match="not the pinned digest"):
        install.install_tetragon()
    monkeypatch.setattr(platform, "machine", lambda: "riscv64")
    with pytest.raises(install.InstallError, match="no release for riscv64"):
        install.install_tetragon()
    assert calls == []


def test_run_raises_on_failure() -> None:
    with pytest.raises(install.InstallError, match="false failed"):
        install._run(["false"])
    assert install._run(["true"]).returncode == 0


def test_cli_install_sets_engine(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(env, "is_root", lambda: True)
    monkeypatch.setattr(env, "has_systemd", lambda: False)
    monkeypatch.setattr(install, "install_tetragon", lambda: ["installed"])
    assert cli.main(["install", "tetragon"]) == 0
    assert config.load(paths)[0].files_engine == "tetragon"

    def boom(_p: Paths) -> list[str]:
        raise install.InstallError("network down")

    monkeypatch.setattr(install, "install_falco", boom)
    assert cli.main(["install", "falco"]) == 1
    assert config.load(paths)[0].files_engine == "tetragon"
    write(paths.etc / "spicealert.toml", "bogus = 1\n")
    assert cli.main(["install", "falco"]) == 1  # broken config: nothing downloaded
