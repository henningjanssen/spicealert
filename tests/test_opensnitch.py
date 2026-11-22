from __future__ import annotations

import configparser
import json
from pathlib import Path

from conftest import write

from spicealert import opensnitch

UBUNTU_DEFAULT = {
    "Server": {"Address": "unix:///tmp/osui.sock", "LogFile": "/var/log/opensnitchd.log"},
    "DefaultAction": "allow",
    "ProcMonitorMethod": "ebpf",
    "LogLevel": 2,
}


def test_daemon_config_patch(tmp_path: Path) -> None:
    f = write(tmp_path / "default-config.json", json.dumps(UBUNTU_DEFAULT))
    assert opensnitch.patch_daemon_config(f, mode="strict", proc_monitor=False)
    cfg = json.loads(f.read_text())
    assert cfg["DefaultAction"] == "deny"
    assert cfg["ProcMonitorMethod"] == "ebpf"
    assert cfg["Server"]["Address"] == "unix:///tmp/osui.sock"
    assert cfg["Server"]["Loggers"] == [opensnitch.SYSLOG_LOGGER]
    assert not opensnitch.patch_daemon_config(f, mode="strict", proc_monitor=False)
    assert opensnitch.patch_daemon_config(f, mode="popup", proc_monitor=True)
    cfg = json.loads(f.read_text())
    assert cfg["DefaultAction"] == "allow" and cfg["ProcMonitorMethod"] == "proc"
    assert len(cfg["Server"]["Loggers"]) == 1


def test_daemon_config_keeps_other_loggers(tmp_path: Path) -> None:
    other = {"Name": "remote", "Server": "10.0.0.1:514", "Format": "json"}
    f = write(tmp_path / "c.json", json.dumps({"Server": {"Loggers": [other]}}))
    opensnitch.patch_daemon_config(f, mode="popup", proc_monitor=False)
    assert json.loads(f.read_text())["Server"]["Loggers"] == [other, opensnitch.SYSLOG_LOGGER]


def test_ui_settings_patch_preserves_foreign_keys(tmp_path: Path) -> None:
    f = write(
        tmp_path / "settings.conf",
        "[General]\nfoo=1\n\n[global]\ndefault_action=0\nTheme=dark\n\n"
        "[statsDialog]\ngeometry=@ByteArray(\\x1\\xd9%)\n",
    )
    assert opensnitch.patch_ui_settings(f, mode="popup", timeout=45)
    ini = configparser.ConfigParser(interpolation=None)
    ini.optionxform = str  # type: ignore[assignment,method-assign]
    ini.read(f)
    assert ini["global"]["default_action"] == "1"
    assert ini["global"]["default_timeout"] == "45"
    assert ini["global"]["disable_popups"] == "false"
    assert ini["global"]["Theme"] == "dark"
    assert ini["General"]["foo"] == "1"
    assert ini["statsDialog"]["geometry"] == "@ByteArray(\\x1\\xd9%)"
    opensnitch.patch_ui_settings(f, mode="passive", timeout=45)
    assert "disable_popups=true" in f.read_text()
    opensnitch.patch_ui_settings(f, mode="strict", timeout=45)
    assert "default_action=0" in f.read_text()


def test_ui_settings_created_from_scratch(tmp_path: Path) -> None:
    f = opensnitch.ui_settings_path(tmp_path)
    assert opensnitch.patch_ui_settings(f, mode="popup", timeout=30)
    assert "[global]" in f.read_text()
