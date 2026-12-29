from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import REPO, write

from spicealert import cli, config, env, falco, files, plugins, watch
from spicealert.env import Paths

# A real alert shape (falco 0.4x, json_output + json_include_output_property).
ALERT = {
    "hostname": "box",
    "output": "10:44:27.2: Warning spicealert ssh-keys: read (file=/home/u/.ssh/id_ed25519 ...)",
    "output_fields": {
        "evt.time": 1700000000000000000,
        "fd.name": "/home/u/.ssh/id_ed25519",
        "proc.cmdline": "cat /home/u/.ssh/id_ed25519",
        "proc.exepath": "/usr/bin/cat",
        "proc.pid": 4242,
        "proc.aexepath[1]": "/usr/bin/dash",
        "proc.acmdline[1]": "sh -c cat /home/u/.ssh/id_ed25519",
        "proc.aexepath[2]": "/opt/node/bin/node",
        "proc.acmdline[2]": "npm-cli.js /opt/npm-cli.js install",
        "proc.aexepath[3]": "/usr/bin/bash",
        "proc.acmdline[3]": "bash",
        "proc.aexepath[4]": None,
        "proc.acmdline[4]": None,
        "user.uid": 1000,
    },
    "priority": "Warning",
    "rule": "spicealert-ssh-keys",
    "source": "syscall",
    "tags": ["spicealert"],
    "time": "2023-11-14T22:13:20.000000000Z",
}


def test_condition() -> None:
    rule = watch.Rule(
        name="x",
        description="d",
        severity="warning",
        files=watch.Match(("/etc/shadow",), ("/home/a/.gnupg/",), ("/.ssh/id_rsa",)),
        skip=watch.Programs(("/usr/bin/ssh",), ("/snap/firefox/",)),
    )
    assert falco.condition(rule) == (
        '(fd.name in ("/etc/shadow") or fd.name startswith "/home/a/.gnupg/" '
        'or (fd.filename in ("id_rsa") and (fd.name endswith "/.ssh/id_rsa"))) and '
        f"({falco.OPEN_READ}) and "
        'not (proc.exepath in ("/usr/bin/ssh") or proc.exepath startswith "/snap/firefox/")'
    )
    only = watch.Rule(
        "b", "d", "critical", rule.files, only=watch.Programs(("/usr/bin/curl",)), block=True
    )
    (r,) = falco.falco_rules([only])
    assert r["condition"].endswith('and (proc.exepath in ("/usr/bin/curl"))')
    assert r["priority"] == "CRITICAL" and "cannot block" in r["output"]


def test_parse() -> None:
    e = falco.parse(json.dumps(ALERT))
    assert e is not None
    assert (e["kind"], e["engine"], e["uid"], e["pid"]) == ("file", "falco", 1000, 4242)
    assert (e["process"], e["path"], e["severity"]) == (
        "/usr/bin/cat",
        "/home/u/.ssh/id_ed25519",
        "warning",
    )
    fields = {"user.uid": 0, "proc.pid": None}
    root = falco.parse(json.dumps(ALERT | {"output_fields": fields}))
    assert root is not None and (root["uid"], root["pid"]) == (0, -1)
    assert falco.parse("Falco initialized with configuration files:") is None
    assert falco.parse("[1, 2]") is None
    bare = falco.parse(json.dumps({"rule": "Terminal shell in container", "priority": "Notice"}))
    assert (
        bare is not None and bare["path"] == "" and bare["uid"] == -1 and bare["severity"] == "info"
    )


@pytest.fixture
def root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(env, "is_root", lambda: True)
    monkeypatch.setattr(env, "has_systemd", lambda: False)


@pytest.mark.usefixtures("root")
def test_apply_writes_and_removes_falco_files(
    paths: Paths, monkeypatch: pytest.MonkeyPatch
) -> None:
    rules_file, conf = paths.falco_etc / falco.RULES_FILE, paths.falco_etc / falco.CONFIG_FILE
    assert cli.main(["apply"]) == 0
    assert not rules_file.exists()  # auto and nothing installed: no engine
    monkeypatch.setattr(env, "which", lambda cmd: f"/usr/bin/{cmd}")
    assert files.resolve(config.load(paths)[0]) == "falco"
    assert cli.main(["apply"]) == 0
    rules = json.loads(rules_file.read_text())  # JSON is YAML; Falco reads it as such
    assert {r["rule"] for r in rules} >= {"spicealert-ssh-keys", "spicealert-shadow"}
    assert json.loads(conf.read_text())["json_output"] is True
    assert json.loads(conf.read_text())["rule_matching"] == "all"
    mtime = rules_file.stat().st_mtime_ns
    assert cli.main(["apply"]) == 0 and rules_file.stat().st_mtime_ns == mtime  # unchanged
    write(paths.etc / "conf.d" / "90.toml", 'files.engine = "none"\n')
    assert cli.main(["apply"]) == 0
    assert not rules_file.exists() and not conf.exists()


@pytest.mark.usefixtures("root")
def test_files_commands(paths: Paths, capsys: pytest.CaptureFixture[str]) -> None:
    dropin = paths.etc / "conf.d" / "50-local.toml"
    assert (
        cli.main(
            ["files", "exclude", "/usr/bin/rsync", "--path", "~/.ssh/id_ed25519", "--watch", "gpg"]
        )
        == 0
    )
    assert (
        '{ program = "/usr/bin/rsync", watch = ["gpg"], home = [".ssh/id_ed25519"] }'
        in dropin.read_text()
    )
    assert (
        cli.main(["files", "block", "curl", "--program", "/usr/bin/curl", "--watch", "ssh-keys"])
        == 0
    )
    assert (
        cli.main(["files", "block", "everyone", "--path", "/etc/shadow"]) == 0
    )  # login readers are trusted
    assert cli.main(["files", "unexclude", "login"]) == 1  # now that would lock everyone out
    assert "locks everyone out" in capsys.readouterr().err
    assert '"!login"' not in dropin.read_text()  # rolled back
    assert cli.main(["files", "unblock", "everyone"]) == 0
    assert cli.main(["files", "block", "bad", "--watch", "nope"]) == 1
    assert cli.main(["files", "block", "x"]) == 1  # no files given
    assert cli.main(["status"]) == 0
    out = capsys.readouterr().out
    assert "blocked:     curl (program /usr/bin/curl; watch ssh-keys)" in out


def test_file_access_analyzer(tmp_path: Path) -> None:
    event = falco.parse(json.dumps(ALERT))
    assert event is not None
    net: dict[str, object] = {"kind": "net", "process": "/usr/bin/curl", "action": "allow"}
    script = REPO / "share" / "plugins" / "analyzers" / "file-access.py"

    def run(events: list[dict[str, object]]) -> str:
        return subprocess.run(
            [sys.executable, "-I", str(script)],
            input=plugins.events_jsonl(events),
            capture_output=True,
            text=True,
            check=True,
            env={"SPICEALERT_STATE_DIR": str(tmp_path)},
        ).stdout

    assert run([event, event, net]) == (
        "warning\t/usr/bin/cat (uid 1000, pid 4242) read /home/u/.ssh/id_ed25519 "
        "[spicealert-ssh-keys], started by /usr/bin/dash (inline code) <- "
        "/opt/node/bin/node /opt/npm-cli.js <- /usr/bin/bash\n"
    )
    assert run([event]) == ""  # once per day
    # the same program and file, started by something else, is news
    assert "started by /usr/bin/zsh\n" in run([event | {"parents": ["/usr/bin/zsh"]}])


def test_validate_checks_file_presets(paths: Paths, tmp_path: Path) -> None:
    good = write(tmp_path / "presets" / "watch" / "ok.toml", 'description = "x"\npaths = ["/x"]\n')
    bad = write(
        tmp_path / "presets" / "readers" / "bad.toml", 'description = "x"\nprograms = ["rel"]\n'
    )
    assert cli.main(["validate", str(good)]) == 0
    assert cli.main(["validate", str(bad)]) == 1


def test_parse_keeps_the_parent_name_of_falcos_own_rules() -> None:
    fields = {"proc.exepath": "/usr/bin/grep", "proc.pname": "lynis", "fd.name": "/etc/pam.conf"}
    event = falco.parse(
        json.dumps({"rule": "Read sensitive file untrusted", "output_fields": fields})
    )
    assert event is not None
    assert event["parent_name"] == "lynis"
