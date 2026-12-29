from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
from conftest import REPO, write

from spicealert import cli, config, containers, env, opensnitch, plugins
from spicealert.env import Paths


def test_parse_inspect() -> None:
    out = "/web-1 172.17.0.2  172.18.0.5 fd00::5\n/db 172.18.0.6 <no value>\n/nonet\n"
    assert containers.parse_inspect(out, "docker") == {
        "172.17.0.2": "docker:web-1",
        "172.18.0.5": "docker:web-1",
        "fd00::5": "docker:web-1",
        "172.18.0.6": "docker:db",
    }


def test_ip_map_and_annotate(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        if cmd[0] == "podman":
            raise subprocess.TimeoutExpired(cmd, 10)
        out = "abc\n" if cmd[1] == "ps" else "/web 172.17.0.2\n"
        return subprocess.CompletedProcess(cmd, 0, out, "")

    monkeypatch.setattr(containers, "which", lambda c: f"/usr/bin/{c}")
    monkeypatch.setattr(subprocess, "run", fake_run)
    mapping = containers.ip_map()
    assert mapping == {"172.17.0.2": "docker:web"}
    events = containers.annotate([{"src_ip": "172.17.0.2"}, {"src_ip": "10.0.0.1"}], mapping)
    assert [e["container"] for e in events] == ["docker:web", ""]


def test_forward_rules_shape() -> None:
    rules = opensnitch.forward_rules(["docker0"])
    assert [r["Target"] for r in rules] == ["accept", "queue", "queue"]
    assert all(r["Description"].startswith("spicealert:") for r in rules)
    new = rules[2]
    assert new["TargetParameters"] == "num 0"
    stmts = [e["Statement"] for e in new["Expressions"]]
    assert stmts[0] == {"Op": "", "Name": "iifname", "Values": [{"Key": "docker0", "Value": ""}]}
    assert stmts[1]["Name"] == "ct" and stmts[1]["Values"] == [{"Key": "state", "Value": "new"}]
    dns = [e["Statement"] for e in rules[1]["Expressions"]]
    assert dns[1] == {"Op": "", "Name": "udp", "Values": [{"Key": "sport", "Value": "53"}]}


def test_patch_system_fw_keeps_foreign_rules(tmp_path: Path) -> None:
    shipped = REPO / "tests" / "fixtures" / "system-fw.json"
    f = write(tmp_path / "system-fw.json", shipped.read_text())
    mine = {"Enabled": True, "Description": "my own", "Expressions": [], "Target": "accept"}
    fw = json.loads(f.read_text())
    fwd = next(
        c
        for g in fw["SystemRules"]
        for c in g.get("Chains") or []
        if c["Table"] == "mangle" and c["Hook"] == "forward"
    )
    fwd["Rules"].append(mine)
    f.write_text(json.dumps(fw))
    assert opensnitch.patch_system_fw(f, ["docker0", "br-*"])
    assert not opensnitch.patch_system_fw(f, ["docker0", "br-*"])  # idempotent

    def forward_chain() -> dict[str, Any]:
        data = json.loads(f.read_text())
        chain: dict[str, Any] = next(
            c
            for g in data["SystemRules"]
            for c in g.get("Chains") or []
            if c["Table"] == "mangle" and c["Hook"] == "forward"
        )
        return chain

    rules = forward_chain()["Rules"]
    assert [r["Description"].startswith("spicealert:") for r in rules[:6]] == [True] * 6
    assert rules[-1] == mine and not any(
        r["Description"].startswith("spicealert:") for r in rules[6:]
    )
    output = [
        c
        for g in json.loads(f.read_text())["SystemRules"]
        for c in g.get("Chains") or []
        if c["Table"] == "mangle" and c["Hook"] == "output"
    ]
    assert output and output[0]["Rules"]  # other chains untouched
    assert opensnitch.patch_system_fw(f, [])
    assert forward_chain()["Rules"] == rules[6:]


def test_patch_system_fw_ignores_the_uis_reformatting(tmp_path: Path) -> None:
    # The UI saves the file through protobuf: other formatting, every default key present.
    shipped = REPO / "tests" / "fixtures" / "system-fw.json"
    f = write(tmp_path / "system-fw.json", shipped.read_text())
    assert opensnitch.patch_system_fw(f, ["docker0", "br-*"])
    fw = json.loads(f.read_text())
    chains = [c for g in fw["SystemRules"] for c in g.get("Chains") or []]
    fwd = next(c for c in chains if c["Table"] == "mangle" and c["Hook"] == "forward")
    fwd["Rules"] = [{"Table": "", "Chain": "", "UUID": "", **r} for r in fwd["Rules"]]
    saved = json.dumps(fw)
    f.write_text(saved)
    assert not opensnitch.patch_system_fw(f, ["docker0", "br-*"])
    assert f.read_text() == saved
    fwd["Rules"][0]["Target"] = "drop"  # a real change to our rule is still repaired
    f.write_text(json.dumps(fw))
    assert opensnitch.patch_system_fw(f, ["docker0", "br-*"])


def test_patch_system_fw_without_file(tmp_path: Path) -> None:
    assert not opensnitch.patch_system_fw(tmp_path / "missing.json", ["docker0"])


def test_apply_enables_forwarding(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(env, "is_root", lambda: True)
    monkeypatch.setattr(env, "has_systemd", lambda: False)
    write(paths.system_fw, (REPO / "tests" / "fixtures" / "system-fw.json").read_text())
    write(paths.daemon_config, "{}")
    assert cli.main(["apply"]) == 0
    assert json.loads(paths.daemon_config.read_text())["InterceptUnknown"] is True
    assert "intercept new connections from docker0" in paths.system_fw.read_text()
    write(paths.etc / "spicealert.toml", "net.forward_interfaces = []\n")
    assert cli.main(["apply"]) == 0
    assert json.loads(paths.daemon_config.read_text())["InterceptUnknown"] is False
    assert "spicealert:" not in paths.system_fw.read_text()


def test_forward_interfaces_validation(paths: Paths) -> None:
    write(paths.etc / "spicealert.toml", 'net.forward_interfaces = ["a b"]\n')
    _, problems = config.load(paths)
    assert any("interface names" in p.message for p in config.errors(problems))


def test_analyzer_names_container(tmp_path: Path) -> None:
    event = {
        "kind": "net",
        "process": "/usr/bin/curl",
        "container": "docker:web",
        "dst_host": "evil.example",
        "dst_ip": "1.2.3.4",
        "dst_port": 443,
        "action": "deny",
        "rule": "spicealert-deny-blocklist-domains",
    }
    script = REPO / "share" / "plugins" / "analyzers" / "blocklist-hits.py"
    r = subprocess.run(
        ["python3", "-I", str(script)],
        input=plugins.events_jsonl([event]),
        capture_output=True,
        text=True,
        check=True,
        env={"SPICEALERT_STATE_DIR": str(tmp_path)},
    )
    assert "/usr/bin/curl in docker:web -> evil.example" in r.stdout
