from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from spicealert import env
from spicealert.env import Paths

REPO = Path(__file__).resolve().parent.parent


@pytest.fixture
def paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Paths:
    """A complete, unprivileged spicealert tree: shipped share/, empty etc/ and state."""
    share = tmp_path / "share"
    shutil.copytree(REPO / "share", share)
    dirs = {
        "SPICEALERT_ETC": tmp_path / "etc",
        "SPICEALERT_SHARE": share,
        "SPICEALERT_STATE_DIR": tmp_path / "state",
        "OPENSNITCH_ETC": tmp_path / "opensnitchd",
        "SPICEALERT_RUN_USER": tmp_path / "run-user",
        "FALCO_ETC": tmp_path / "falco",
        "TETRAGON_ETC": tmp_path / "tetragon",
        "SPICEALERT_APT_SOURCES": tmp_path / "apt",
        "SPICEALERT_YUM_REPOS": tmp_path / "yum",
        "SPICEALERT_KEYRINGS": tmp_path / "keyrings",
        "SPICEALERT_QUADLET_DIR": tmp_path / "quadlets",
        "SPICEALERT_SYSTEMD_ETC": tmp_path / "systemd",
    }
    for key, d in dirs.items():
        d.mkdir(exist_ok=True)
        monkeypatch.setenv(key, str(d))
    osrelease = tmp_path / "osrelease"
    osrelease.write_text("6.8.0-generic\n")
    monkeypatch.setenv("OSRELEASE_FILE", str(osrelease))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "home" / ".config"))
    (tmp_path / "home").mkdir()
    return Paths.from_env()


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


@pytest.fixture(autouse=True)
def no_engines(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests never see the host's Falco/Tetragon; tests that need one patch env.which."""
    real = env.which
    monkeypatch.setattr(
        env, "which", lambda cmd: None if cmd in ("falco", "tetragon") else real(cmd)
    )
