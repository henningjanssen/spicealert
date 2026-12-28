from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
from conftest import write

from spicealert import cli, config, env, falco, tetragon, watch
from spicealert.env import Paths

# Shape of a Tetragon 1.x process_kprobe export line.
EVENT = {
    "process_kprobe": {
        "process": {
            "pid": 4242,
            "uid": 1000,
            "cwd": "/home/u",
            "binary": "/usr/bin/cat",
            "arguments": "/home/u/.ssh/id_ed25519",
        },
        "parent": {"binary": "/usr/bin/python3.14", "arguments": "/opt/tool.py -v"},
        "ancestors": [{"binary": "/usr/bin/bash"}],
        "function_name": "security_file_open",
        "args": [{"file_arg": {"path": "/home/u/.ssh/id_ed25519", "permission": "-rw-------"}}],
        "action": "KPROBE_ACTION_POST",
        "policy_name": "spicealert-ssh-keys",
        "message": "spicealert ssh-keys: SSH private keys",
        "tags": ["spicealert", "warning"],
    },
    "node_name": "box",
    "time": "2026-11-22T10:00:00Z",
}


TETRAGON_BLOCK = (
    'files.engine = "tetragon"\n'
    'files.block = [{ name = "c", program = "/usr/bin/curl", watch = ["ssh-keys"] }]\n'
)


def _rule(**kw: Any) -> watch.Rule:
    base: dict[str, Any] = {
        "name": "x",
        "description": "d",
        "severity": "warning",
        "files": watch.Match(("/etc/shadow",), ("/home/a/.gnupg/",), ("/.ssh/id_rsa",)),
    }
    return watch.Rule(**(base | kw))


def test_selectors_one_per_operator() -> None:
    sels = tetragon.selectors(_rule(skip=watch.Programs(("/usr/bin/ssh",))), override=True)
    assert [s["matchArgs"][0]["operator"] for s in sels] == ["Equal", "Prefix", "Postfix"]
    assert all(
        s["matchBinaries"] == [{"operator": "NotIn", "values": ["/usr/bin/ssh"]}] for s in sels
    )
    assert all(s["matchActions"] == [{"action": "Post"}] for s in sels)


def test_mixed_programs_become_prefixes_and_blocks_override() -> None:
    skip = watch.Programs(("/usr/bin/ssh",), ("/snap/firefox/",))
    (sel, *_) = tetragon.selectors(_rule(skip=skip), override=True)
    assert sel["matchBinaries"] == [
        {"operator": "NotPrefix", "values": ["/usr/bin/ssh", "/snap/firefox/"]}
    ]
    block = _rule(block=True, only=watch.Programs(("/usr/bin/curl",)))
    (sel, *_) = tetragon.selectors(block, override=True)
    assert sel["matchBinaries"] == [{"operator": "In", "values": ["/usr/bin/curl"]}]
    assert sel["matchActions"][0] == {"action": "Override", "argError": -1}
    (sel, *_) = tetragon.selectors(block, override=False)
    assert sel["matchActions"] == [{"action": "Post"}]


def test_only_blocking_policies_disable_kprobe_multi() -> None:
    def options(*, block: bool, override: bool) -> object:
        (p,) = tetragon.policies([_rule(block=block)], override=override).values()
        return p["spec"].get("options")

    assert options(block=True, override=True) == [{"name": "disable-kprobe-multi", "value": "1"}]
    assert options(block=True, override=False) is None
    assert options(block=False, override=True) is None


def test_policies_respect_selector_and_value_limits() -> None:
    many = watch.Match(suffixes=tuple(f"/f{i}" for i in range(50)))  # 7 selectors
    pols = tetragon.policies([_rule(files=many)], override=True)
    assert list(pols) == ["spicealert-x", "spicealert-x-2"]
    for p in pols.values():
        (kp,) = p["spec"]["kprobes"]
        assert len(kp["selectors"]) <= tetragon.MAX_SELECTORS
        assert all(
            len(s["matchArgs"][0]["values"]) <= tetragon.MAX_FILE_VALUES for s in kp["selectors"]
        )
    total = sum(
        len(s["matchArgs"][0]["values"])
        for p in pols.values()
        for s in p["spec"]["kprobes"][0]["selectors"]
    )
    assert total == 50


def test_parse() -> None:
    e = tetragon.parse(json.dumps(EVENT))
    assert e is not None
    assert (e["engine"], e["uid"], e["process"], e["path"]) == (
        "tetragon",
        1000,
        "/usr/bin/cat",
        "/home/u/.ssh/id_ed25519",
    )
    assert (e["access"], e["severity"], e["rule"]) == ("open", "warning", "spicealert-ssh-keys")
    assert e["parents"] == ["/usr/bin/python3.14 /opt/tool.py", "/usr/bin/bash"]
    denied = json.loads(json.dumps(EVENT))
    denied["process_kprobe"]["action"] = "KPROBE_ACTION_OVERRIDE"
    d = tetragon.parse(json.dumps(denied))
    assert d is not None and (d["access"], d["severity"]) == ("denied", "critical")
    assert tetragon.parse('{"process_exec": {}}') is None
    assert tetragon.parse("not json") is None
    odd = tetragon.parse(json.dumps({"process_kprobe": {"process": {"uid": "x"}, "args": ["?"]}}))
    assert odd is not None and odd["uid"] == -1 and odd["path"] == ""


@pytest.fixture
def root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(env, "is_root", lambda: True)
    monkeypatch.setattr(env, "has_systemd", lambda: False)


@pytest.mark.usefixtures("root")
def test_switching_engines(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "KERNEL_CONFIG", str(write(paths.state / "kconfig", "CONFIG_BPF_KPROBE_OVERRIDE=y\n"))
    )
    write(paths.etc / "conf.d" / "10.toml", 'files.engine = "falco"\n')
    assert cli.main(["apply"]) == 0
    assert (paths.falco_etc / falco.RULES_FILE).exists()
    write(
        paths.etc / "conf.d" / "10.toml",
        TETRAGON_BLOCK,
    )
    assert cli.main(["apply"]) == 0
    assert not (paths.falco_etc / falco.RULES_FILE).exists()
    pdir = paths.tetragon_etc / tetragon.POLICY_DIR
    names = {f.stem for f in pdir.glob("*.yaml")}
    assert {"spicealert-ssh-keys", "spicealert-shadow", "spicealert-block-c"} <= names
    block = json.loads((pdir / "spicealert-block-c.yaml").read_text())
    assert block["spec"]["kprobes"][0]["selectors"][0]["matchActions"][0]["action"] == "Override"
    assert (paths.tetragon_etc / tetragon.ALLOWLIST).read_text() == tetragon.ALLOWLIST_VALUE
    write(pdir / "mine.yaml", "{}")
    write(pdir / "spicealert-stale.yaml", "{}")
    assert cli.main(["apply"]) == 0
    assert not (pdir / "spicealert-stale.yaml").exists() and (pdir / "mine.yaml").exists()
    write(paths.etc / "conf.d" / "10.toml", 'files.engine = "none"\n')
    assert cli.main(["apply"]) == 0
    assert {f.name for f in pdir.iterdir()} == {"mine.yaml"}
    assert not (paths.tetragon_etc / tetragon.ALLOWLIST).exists()


@pytest.mark.usefixtures("root")
def test_no_override_kernel_warns(
    paths: Paths, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(
        "KERNEL_CONFIG",
        str(write(paths.state / "kconfig", "# CONFIG_BPF_KPROBE_OVERRIDE is not set\n")),
    )
    write(
        paths.etc / "conf.d" / "10.toml",
        TETRAGON_BLOCK,
    )
    assert cli.main(["apply"]) == 0
    assert "blocks only alert" in capsys.readouterr().err
    assert env.kernel_option("CONFIG_BPF_KPROBE_OVERRIDE") is False
    monkeypatch.setenv("KERNEL_CONFIG", str(paths.state / "missing"))
    assert env.kernel_option("CONFIG_BPF_KPROBE_OVERRIDE") is None


def test_events_service_toggles_only_on_change(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    enabled = {"now": False}

    def fake_run(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0 if enabled["now"] else 1, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    tetragon.events_service(False)
    assert calls == [["systemctl", "is-enabled", "--quiet", tetragon.EVENTS_SERVICE]]
    tetragon.events_service(True)
    assert calls[-1] == ["systemctl", "enable", "--now", tetragon.EVENTS_SERVICE]


def test_tetragon_config_accepted(paths: Paths, tmp_path: Path) -> None:
    write(
        paths.etc / "spicealert.toml",
        'files.engine = "tetragon"\nfiles.block = [{ name = "a", watch = ["gpg"] }]\n',
    )
    _, problems = config.load(paths)
    assert problems == []
