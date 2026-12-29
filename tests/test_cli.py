from __future__ import annotations

import json
import os
import pwd
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
from conftest import REPO, write

from spicealert import cli, commands, env, journal, notify, opensnitch
from spicealert.env import Paths


@pytest.fixture
def root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(env, "is_root", lambda: True)
    monkeypatch.setattr(env, "has_systemd", lambda: False)


def test_validate_and_config(paths: Paths, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["validate"]) == 0
    write(paths.etc / "spicealert.toml", 'net.mode = "nope"\n')
    assert cli.main(["validate"]) == 1
    assert "spicealert.toml:1: error" in capsys.readouterr().err
    assert cli.main(["validate", str(REPO / "share")]) == 0
    capsys.readouterr()
    write(paths.etc / "spicealert.toml", "net.sources = []\n")
    assert cli.main(["validate", "--user", str(paths.etc)]) == 0  # only a warning
    assert "not allowed in a user config" in capsys.readouterr().err


def test_config_shows_origin(paths: Paths, capsys: pytest.CaptureFixture[str]) -> None:
    write(paths.etc / "spicealert.toml", 'net.mode = "strict"\n')
    assert cli.main(["config"]) == 0
    out = capsys.readouterr().out
    assert (
        f'net.mode = "strict"  # {paths.share / "defaults.toml"}, {paths.etc / "spicealert.toml"}'
        in out
    )


@pytest.mark.usefixtures("root")
def test_apply_writes_rules_and_daemon_config(paths: Paths) -> None:
    write(paths.daemon_config, '{"DefaultAction": "allow"}')
    write(paths.etc / "spicealert.toml", 'net.mode = "strict"\nnet.exclude = ["firefox"]\n')
    assert cli.main(["apply"]) == 0
    assert (paths.rules_dir / "spicealert-allow-firefox.json").exists()
    assert json.loads(paths.daemon_config.read_text())["DefaultAction"] == "deny"
    assert (paths.lists_dir / "domains").is_dir()


@pytest.mark.usefixtures("root")
def test_apply_refuses_invalid_config(paths: Paths, capsys: pytest.CaptureFixture[str]) -> None:
    write(paths.etc / "spicealert.toml", 'net.exclude = ["nope"]\n')
    assert cli.main(["apply"]) == 1
    assert "nothing was changed" in capsys.readouterr().err
    assert not paths.rules_dir.exists() or not list(paths.rules_dir.iterdir())


def test_apply_needs_root(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(env, "is_root", lambda: False)
    assert cli.main(["apply"]) == 1


@pytest.mark.usefixtures("root")
def test_apply_for_user(paths: Paths) -> None:
    write(env.user_config_dir() / "spicealert.toml", 'net.exclude = ["thunderbird"]\n')
    assert cli.main(["apply", "--for-user", str(os.getuid())]) == 0
    assert (paths.rules_dir / f"spicealert-u{os.getuid()}-allow-thunderbird.json").exists()


@pytest.mark.usefixtures("root")
def test_exclude_unexclude_and_mode(paths: Paths) -> None:
    assert cli.main(["net", "exclude", "chromium"]) == 0
    assert (paths.rules_dir / "spicealert-allow-chromium.json").exists()
    assert cli.main(["net", "unexclude", "chromium"]) == 0
    assert not (paths.rules_dir / "spicealert-allow-chromium.json").exists()
    assert cli.main(["net", "exclude", "nonsense"]) == 1
    assert (
        cli.main(["net", "exclude", "/usr/bin/curl", "--host", "api.github.com", "--port", "443"])
        == 0
    )
    (narrowed,) = paths.rules_dir.glob("spicealert-allow-usr-bin-curl-*.json")
    assert "dest.host" in narrowed.read_text()
    assert cli.main(["net", "exclude", "firefox", "--port", "0"]) == 1
    assert cli.main(["net", "unexclude", "/usr/bin/curl"]) == 0
    assert not list(paths.rules_dir.glob("spicealert-allow-usr-bin-curl*"))
    assert cli.main(["net", "mode", "passive"]) == 0
    assert 'net.mode = "passive"' in (paths.etc / "conf.d" / "50-local.toml").read_text()
    assert (paths.rules_dir / "spicealert-allow-all.json").exists()
    assert cli.main(["net", "mode", "popup"]) == 0
    assert not (paths.rules_dir / "spicealert-allow-all.json").exists()


def test_non_root_exclude_goes_through_sudo(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(env, "is_root", lambda: False)
    monkeypatch.setattr(env, "which", lambda c: f"/usr/bin/{c}")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_: calls.append(cmd) or subprocess.CompletedProcess(cmd, 0),  # type: ignore[func-returns-value]
    )
    assert cli.main(["net", "exclude", "chromium"]) == 0
    assert calls[0][0] == "sudo" and calls[0][-3:] == ["net", "exclude", "chromium"]
    assert "--preserve-env=" in calls[0][1]
    assert cli.main(["net", "exclude", "--user", "firefox"]) == 0
    assert calls[1][-3:] == ["apply", "--for-user", str(os.getuid())]
    assert "firefox" in (env.user_config_dir() / "conf.d" / "50-local.toml").read_text()


def test_user_init_desktop_and_wsl(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(env, "is_root", lambda: False)
    assert cli.main(["user-init"]) == 0
    settings = opensnitch.ui_settings_path(Path.home()).read_text()
    assert "default_action=1" in settings and "default_timeout=30" in settings
    paths.osrelease.write_text("5.15.167.4-microsoft-standard-WSL2\n")
    assert cli.main(["user-init"]) == 0
    assert cli.main(["user-init"]) == 0
    profile = (Path.home() / ".profile").read_text()
    assert profile.count(commands.PROFILE_MARK) == 1


def test_update_writes_lists(paths: Paths, monkeypatch: pytest.MonkeyPatch, root: None) -> None:
    src = write(paths.etc / "sources.d" / "local.sh", "#!/bin/sh\necho evil.example.com\n")
    src.chmod(0o755)
    broken = write(paths.etc / "sources.d" / "broken.sh", "#!/bin/sh\nexit 1\n")
    broken.chmod(0o755)
    write(
        paths.etc / "spicealert.toml",
        'net.sources = ["!hagezi-tif-mini", "!feodo-ips", "!spamhaus-drop", "local", "broken"]\n',
    )
    monkeypatch.setattr(env, "is_root", lambda: False)  # don't drop privileges in the runner
    monkeypatch.setattr(commands, "_require_root", lambda _: None)
    logged: list[str] = []
    monkeypatch.setattr(notify, "journal", lambda _sev, msg: logged.append(msg))
    assert cli.main(["update"]) == 1  # one source failed
    assert (paths.lists_dir / "domains" / "local.txt").read_text() == "0.0.0.0 evil.example.com\n"
    state = json.loads((paths.state / "last-update.json").read_text())
    assert state["failed"] == ["broken"] and "local" in state["sources"]
    assert any("broken failed" in m for m in logged)


def test_analyze_notifies(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(commands, "_require_root", lambda _: None)
    event = {
        "kind": "net",
        "process": "/usr/bin/curl",
        "dst_host": "evil.example.com",
        "dst_ip": "1.2.3.4",
        "dst_port": 443,
        "action": "deny",
        "rule": "spicealert-deny-blocklist-domains",
    }
    monkeypatch.setattr(journal, "read_new", lambda *_: iter([event] * 7))
    sent: list[tuple[str, str]] = []
    logged: list[str] = []
    monkeypatch.setattr(notify, "journal", lambda _sev, msg: logged.append(msg))
    monkeypatch.setattr(
        notify,
        "desktop",
        lambda _p, _u, sev, msg: sent.append((sev, msg)) or 1,  # type: ignore[func-returns-value]
    )
    assert cli.main(["analyze"]) == 0
    assert logged == [
        "[blocklist-hits] blocked /usr/bin/curl -> evil.example.com (7x): "
        "destination is on a blocklist"
    ]
    assert sent == [("critical", logged[0].removeprefix("[blocklist-hits] "))]


def test_status_and_doctor_run(
    paths: Paths, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(opensnitch, "daemon_active", lambda: False)
    assert cli.main(["status"]) == 0
    assert "last update: never" in capsys.readouterr().out
    assert cli.main(["doctor"]) in (0, 1)
    assert "UI settings initialised" in capsys.readouterr().out


def test_completion(
    paths: Paths,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ext = write(tmp_path / "bin" / "spicealert-hello", "#!/bin/sh\necho hi\n")
    ext.chmod(0o755)
    monkeypatch.setenv("PATH", f"{ext.parent}{os.pathsep}{os.environ['PATH']}")
    assert cli.main(["__complete", "commands"]) == 0
    words = capsys.readouterr().out.split()
    builtin = cli.builtin_commands(cli.build_parser())
    assert set(builtin) <= set(words) and "hello" in words and "__complete" not in words
    for kind, expected in (
        ("presets", "firefox"),
        ("modes", "strict"),
        ("shells", "fish"),
        ("sources", "feodo-ips"),
        ("analyzers", "rare-port"),
        ("observe", "enable"),
        ("components", "grafana"),
    ):
        cli.main(["__complete", kind])
        assert expected in capsys.readouterr().out.split()
    for shell, name in commands.SHELLS.items():
        assert cli.main(["autocomplete", shell]) == 0
        script = capsys.readouterr().out
        assert script == (REPO / "src" / "spicealert" / "completions" / name).read_text()
        assert "spicealert __complete commands" in script


def test_external_subcommand_is_executed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ext = write(tmp_path / "spicealert-hello", "#!/bin/sh\n")
    ext.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    seen: list[Any] = []
    monkeypatch.setattr(os, "execv", lambda *a: seen.append(a))
    with pytest.raises(SystemExit):  # execv is faked, so argparse sees an unknown command
        cli.main(["hello", "x"])
    assert seen[0] == (str(ext), [str(ext), "x"])


def test_non_root_without_sudo_fails_cleanly(
    paths: Paths, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(env, "is_root", lambda: False)
    monkeypatch.setattr(env, "which", lambda _c: None)
    assert cli.main(["net", "exclude", "chromium"]) == 1
    assert "as root" in capsys.readouterr().err


def test_apprise(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(notify, "which", lambda cmd: f"/usr/bin/{cmd}")
    assert notify.apprise(paths, "critical", "x") is False  # no config: nothing sent
    cfg = write(paths.etc / "apprise.yml", "urls:\n  - ntfy://example/topic\n")
    cfg.chmod(0o644)
    assert notify.apprise(paths, "critical", "hello")
    assert calls == [
        ["apprise", "-c", str(cfg), "-n", "failure", "-t", "spicealert: critical", "-b", "hello"]
    ]
    checks = {c: ok for ok, c, _ in commands.doctor_checks(paths)}
    assert checks[f"{cfg} is private (it holds tokens)"] is None
    cfg.chmod(0o600)
    checks = {c: ok for ok, c, _ in commands.doctor_checks(paths)}
    assert checks[f"{cfg} is private (it holds tokens)"] is True


def test_snooze_pauses_desktop_notifications(
    paths: Paths, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("SUDO_USER", raising=False)
    write(paths.run_user / str(os.getuid()) / "bus", "")
    monkeypatch.setattr(notify, "which", lambda cmd: f"/usr/bin/{cmd}")
    monkeypatch.setattr(subprocess, "run", lambda cmd, **_: subprocess.CompletedProcess(cmd, 0))
    me = pwd.getpwuid(os.getuid()).pw_name

    def sent() -> int:
        return notify.desktop(paths, [me], "critical", "x")

    assert sent() == 1
    assert cli.main(["snooze", "2h"]) == 0
    assert sent() == 0
    assert cli.main(["validate"]) == 0
    capsys.readouterr()
    cli.main(["status"])
    assert "snoozed:     until 20" in capsys.readouterr().out
    later = time.time() + 2 * 3600 + 1
    with monkeypatch.context() as m:
        m.setattr(time, "time", lambda: later)
        assert sent() == 1  # ends by itself
    assert cli.main(["unsnooze"]) == 0
    assert sent() == 1
    assert cli.main(["unsnooze"]) == 0  # nothing to undo is fine
    for bad in ("2", "0h", "2w", "99999d"):
        assert cli.main(["snooze", bad]) == 1
    monkeypatch.setenv("SUDO_USER", "me")
    assert cli.main(["snooze", "2h"]) == 1  # would only snooze root
