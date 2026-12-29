from __future__ import annotations

import http.server
import json
import os
import re
import subprocess
import threading
from pathlib import Path
from typing import Any

import pytest
from conftest import REPO, write

from spicealert import cli, commands, config, env, journal, observe
from spicealert.env import Paths


@pytest.fixture
def root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(env, "is_root", lambda: True)
    monkeypatch.setattr(env, "has_systemd", lambda: False)


def test_validation(paths: Paths) -> None:
    for comps, err in (
        ('["grafana"]', "need 'victorialogs'"),
        ('["kibana"]', "unknown observe component"),
        ('[]\nobserve.grafana_host = "localhost"', "must be an IPv4 address"),
        ("[]\nobserve.grafana_port = 0", "must be 1..65535"),
        ("[]\nobserve.grafana_port = 9093", "must be 1..65535"),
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


@pytest.mark.usefixtures("root")
def test_enable_and_disable(
    paths: Paths, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    dropin = paths.etc / "conf.d" / "50-local.toml"
    monkeypatch.setattr(subprocess, "run", lambda cmd, **_: subprocess.CompletedProcess(cmd, 0))
    monkeypatch.setattr(observe, "journal_upload_installed", lambda: True)
    monkeypatch.setattr(env, "which", lambda _: None)
    assert cli.main(["observe", "enable", "victorialogs"]) == 1
    assert "install podman" in capsys.readouterr().err and not dropin.exists()

    monkeypatch.setattr(env, "which", lambda c: f"/usr/bin/{c}" if c in ("podman", "nft") else None)
    assert cli.main(["observe", "enable", "grafana"]) == 1  # needs victorialogs
    assert not dropin.exists()
    assert cli.main(["observe", "enable", "grafana", "victorialogs"]) == 0
    quadlet = paths.quadlet_dir / "spicealert-grafana.container"
    assert "PublishPort=127.0.0.1:3000:3000\n" in quadlet.read_text()
    assert cli.main(["observe", "enable", "grafana", "--grafana-port", "9428"]) == 1
    assert cli.main(["observe", "enable", "grafana", "--grafana-port", "3001"]) == 0
    assert "PublishPort=127.0.0.1:3001:3000\n" in quadlet.read_text()
    assert cli.main(["observe", "enable", "grafana", "--grafana-host", "nope"]) == 1
    assert cli.main(["observe", "enable", "grafana", "--grafana-host", "192.168.1.5"]) == 0
    assert "PublishPort=192.168.1.5:3001:3000\n" in quadlet.read_text()  # keeps the port
    before = dropin.read_text()
    assert cli.main(["observe", "disable", "victorialogs"]) == 1  # grafana still needs it
    assert dropin.read_text() == before
    assert cli.main(["observe", "disable", "grafana"]) == 0
    assert not (paths.quadlet_dir / "spicealert-grafana.container").exists()
    assert (paths.quadlet_dir / "spicealert-victorialogs.container").exists()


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
    enable_docker = ["systemctl", "enable", "--now", observe.DOCKER]
    restart = next(i for i, c in enumerate(calls) if c[1] == "restart")
    assert calls.index(enable_docker) < restart  # Grafana needs the network when it starts
    assert any(c[:4] == ["podman", "secret", "create", "--replace"] for c in calls)
    calls.clear()
    observe.apply(["victorialogs", "grafana"], paths)
    assert [c for c in calls if c[0] == "systemctl"] == [enable_docker]  # for upgrades
    calls.clear()
    observe.apply([], paths)
    assert calls[0][:2] == ["systemctl", "stop"]
    assert ["systemctl", "disable", "--now", observe.FIREWALL, observe.DOCKER] in calls
    assert ["systemctl", "disable", "--now", observe.UPLOAD] in calls
    calls.clear()
    observe.apply([], paths)
    assert calls == []  # nothing changed, nothing touched


def test_grafana_health(
    paths: Paths, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    status = 200

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(status if self.path == "/api/health" else 404)
            self.end_headers()

        def log_message(self, *_: Any) -> None:
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_port
    assert observe.grafana_healthy("127.0.0.1", port)

    monkeypatch.setattr(env, "is_root", lambda: True)
    monkeypatch.setattr(env, "has_systemd", lambda: True)
    monkeypatch.setattr(env, "which", lambda c: f"/usr/bin/{c}" if c in ("podman", "nft") else None)
    monkeypatch.setattr(observe, "journal_upload_installed", lambda: True)
    monkeypatch.setattr(subprocess, "run", lambda cmd, **_: subprocess.CompletedProcess(cmd, 0))
    monkeypatch.setattr(commands, "GRAFANA_WAIT", 0)
    enable = ["observe", "enable", "victorialogs", "grafana", "--grafana-port", str(port)]
    assert cli.main(enable) == 0
    status = 503
    assert not observe.grafana_healthy("127.0.0.1", port)
    server.shutdown()
    server.server_close()
    assert cli.main(enable) == 1  # systemd says active, nothing answers
    assert "doesn't answer" in capsys.readouterr().err
    checks = {c: ok for ok, c, _ in commands.observe_checks(config.load(paths)[0])}
    assert checks["spicealert-grafana.service is active"]
    assert checks[f"Grafana answers at http://127.0.0.1:{port}"] is False


def test_docker_forward_script(tmp_path: Path) -> None:
    log = tmp_path / "log"
    ours = "-A DOCKER-USER -i old0 -m comment --comment spicealert-observe -j ACCEPT"
    write(
        tmp_path / "iptables",
        f'#!/bin/sh\necho "$@" >>{log}\n[ "$2" != -S ] || cat <<\'E\'\n'
        f"-N DOCKER-USER\n-A DOCKER-USER -s 10.0.0.1/32 -j DROP\n{ours}\nE\n",
    ).chmod(0o755)
    write(tmp_path / "podman", "#!/bin/sh\necho podman7\n").chmod(0o755)
    script = REPO / "share" / "observe" / "docker-forward.sh"
    cmd = ["/bin/sh", str(script), "add"]
    subprocess.run(cmd, check=True, env={"PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"})
    calls = log.read_text().splitlines()
    assert [c for c in calls if " -D " in c] == [ours.replace("-A", "-w -D")]  # only our rule
    added = [c for c in calls if " -I " in c]
    assert "-i podman7" in added[0] and "-o podman7" in added[1]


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


def test_shipped_dashboards() -> None:
    files = sorted((REPO / "share" / "observe" / "grafana" / "dashboards").glob("*.json"))
    dashboards = [json.loads(f.read_text()) for f in files]
    uids = [d["uid"] for d in dashboards]
    assert "spicealert" in uids and len(set(uids)) == len(uids) >= 4
    parsers: dict[str, set[str]] = {}  # the hidden variables every dashboard repeats
    for d in dashboards:
        assert d["tags"] == ["spicealert"]  # the links between dashboards use the tag
        variables = {v["name"]: v for v in d["templating"]["list"]}
        for name in ("net", "files"):
            if name in variables:
                parsers.setdefault(name, set()).add(variables[name]["query"])
        ids = [p["id"] for p in d["panels"]]
        assert len(set(ids)) == len(ids)
        for p in d["panels"]:
            for target in p.get("targets", []):
                assert target["datasource"]["uid"] == "victorialogs"
                used = set(re.findall(r"\$\{(\w+):raw\}", target["expr"]))
                assert used <= set(variables), p["title"]
        for uid, var in re.findall(r"/d/([\w-]+)\?var-(\w+)=", json.dumps(d)):
            linked = dashboards[uids.index(uid)]["templating"]["list"]
            assert var in {v["name"] for v in linked}
    assert {k: len(v) for k, v in parsers.items()} == {"net": 1, "files": 1}

    # The dashboards' regex must read OpenSnitch's lines as journal.parse_csv does.
    quoted = re.search(r'extract_regexp ("(?:[^"\\]|\\.)*")', next(iter(parsers["net"])))
    assert quoted
    for line in (
        "10.0.0.2,1,1.1.1.1,example.org,443,tcp,42,1000,/usr/bin/curl,[curl a,b],/home/me,allow,r",
        "10.0.0.2,1,1.1.1.1,,53,udp6,0,4294967295,,[],,deny,",
        "10.0.0.2,1,1.1.1.1,,53,udp,1,0,/opt/a,b,[b x],y [z]],/tmp/c,d,<nil>,<nil>",
    ):
        event = journal.parse_csv(line)
        match = re.search(json.loads(quoted[1]), line)
        assert event and match
        got = match.groupdict()
        for key in ("dst_ip", "dst_host", "dst_port", "pid", "uid", "process", "args", "cwd"):
            assert got[key] == str(event[key]), (line, key)
