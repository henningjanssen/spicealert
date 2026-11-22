from __future__ import annotations

import subprocess
from typing import Any

import pytest
from conftest import REPO, write

from spicealert import cli, config, env, observe
from spicealert.env import Paths


@pytest.fixture
def root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(env, "is_root", lambda: True)
    monkeypatch.setattr(env, "has_systemd", lambda: False)


def test_validation(paths: Paths) -> None:
    for comps, err in (
        ('["grafana"]', "need 'victorialogs'"),
        ('["kibana"]', "unknown observe component"),
    ):
        write(paths.etc / "spicealert.toml", f"observe.components = {comps}\n")
        _, problems = config.load(paths)
        assert any(err in p.message for p in config.errors(problems)), problems


@pytest.mark.usefixtures("root")
def test_apply_installs_and_removes_quadlets(paths: Paths) -> None:
    write(
        paths.etc / "conf.d" / "10.toml",
        'observe.components = ["victorialogs", "grafana", "alerting"]\n',
    )
    assert cli.main(["apply"]) == 0
    names = {f.name for f in paths.quadlet_dir.iterdir()}
    assert names == {
        "spicealert.network",
        "spicealert-victorialogs.container",
        "spicealert-grafana.container",
        "spicealert-vmalert.container",
        "spicealert-alertmanager.container",
    }
    grafana = (paths.quadlet_dir / "spicealert-grafana.container").read_text()
    assert (
        f"Volume={paths.share}/observe/grafana/provisioning:" in grafana
        and "@SHARE@" not in grafana
    )
    upload = paths.systemd_etc / "journal-upload.conf.d" / "spicealert.conf"
    assert "URL=http://127.0.0.1:9428/insert/journald" in upload.read_text()
    pw = paths.etc / "observe" / "grafana-admin-password"
    assert pw.stat().st_mode & 0o777 == 0o600 and len(pw.read_text()) >= 20
    first = pw.read_text()
    write(paths.quadlet_dir / "other.container", "[Container]\n")
    write(paths.etc / "conf.d" / "10.toml", 'observe.components = ["victorialogs"]\n')
    assert cli.main(["apply"]) == 0
    assert {f.name for f in paths.quadlet_dir.iterdir()} == {
        "spicealert.network",
        "spicealert-victorialogs.container",
        "other.container",
    }
    assert pw.read_text() == first  # never regenerated
    write(paths.etc / "conf.d" / "10.toml", "observe.components = []\n")
    assert cli.main(["apply"]) == 0
    assert {f.name for f in paths.quadlet_dir.iterdir()} == {"other.container"}
    assert not upload.exists()


def test_apply_drives_systemd(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(env, "has_systemd", lambda: True)
    monkeypatch.setattr(env, "which", lambda cmd: f"/usr/bin/{cmd}")
    observe.apply(["victorialogs", "grafana"], paths)
    assert ["systemctl", "enable", "--now", observe.FIREWALL] in calls
    assert ["systemctl", "enable", "--now", observe.UPLOAD] in calls
    assert [
        "systemctl",
        "restart",
        "spicealert-victorialogs.service",
        "spicealert-grafana.service",
    ] in calls
    assert any(c[:4] == ["podman", "secret", "create", "--replace"] for c in calls)
    calls.clear()
    observe.apply([], paths)
    assert calls[0][:2] == ["systemctl", "stop"]
    assert ["systemctl", "disable", "--now", observe.FIREWALL] in calls
    assert ["systemctl", "disable", "--now", observe.UPLOAD] in calls
    calls.clear()
    observe.apply([], paths)
    assert calls == []  # nothing changed, nothing touched


def test_shipped_quadlets_reference_existing_files() -> None:
    share = REPO / "share" / "observe"
    for comp, names in observe.COMPONENTS.items():
        for n in names:
            text = (share / "quadlets" / n).read_text()
            assert comp == "victorialogs" or "Image=" in text or n.endswith(".network")
            for line in text.splitlines():
                if line.startswith("Image="):
                    assert "@sha256:" in line, line  # pinned by digest
                if line.startswith("Volume=@SHARE@"):
                    src = line.removeprefix("Volume=@SHARE@/").split(":")[0]
                    assert (REPO / "share" / src).exists(), line
