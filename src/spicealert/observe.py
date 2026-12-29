"""Optional log stack (observe.components): VictoriaLogs, Grafana, vmalert + Alertmanager.

Each component is a set of Podman quadlet files that `apply` copies into
/etc/containers/systemd (systemd generates the services). With `victorialogs`,
systemd-journal-upload ships the whole journal into it. A small nftables table keeps
the unauthenticated APIs away from non-root users (ADR 0016).
"""

from __future__ import annotations

import http.client
import ipaddress
import os
import secrets
import subprocess
import time
from pathlib import Path

from spicealert import env
from spicealert.env import Paths, write_if_changed

COMPONENTS = {
    "victorialogs": ("spicealert.network", "spicealert-victorialogs.container"),
    "grafana": ("spicealert.network", "spicealert-grafana.container"),
    "alerting": (
        "spicealert.network",
        "spicealert-alertmanager.container",
        "spicealert-vmalert.container",
    ),
}
NEEDS_LOGS = ("grafana", "alerting")
ROOT_ONLY_PORTS = (9428, 8880, 9093)  # share/observe/firewall.nft rejects non-root users here
FIREWALL = "spicealert-observe-firewall.service"
DOCKER = "spicealert-observe-docker.service"  # rules in Docker's firewall, if Docker runs
UPLOAD = "systemd-journal-upload.service"
GRAFANA_SECRET = "spicealert-grafana-admin"  # noqa: S105 the podman secret's name
UPLOAD_CONF = "[Upload]\nURL=http://127.0.0.1:9428/insert/journald\n"
# Root, so the firewall rule (skuid 0) lets it through; it reads the journal anyway.
UPLOAD_SERVICE = "[Service]\nDynamicUser=no\nUser=root\nGroup=root\n"


def problems(components: list[str]) -> list[str]:
    bad = [c for c in components if c not in COMPONENTS]
    out = [f"unknown observe component '{c}' ({', '.join(COMPONENTS)})" for c in bad]
    if any(c in components for c in NEEDS_LOGS) and "victorialogs" not in components:
        out.append("observe components grafana and alerting need 'victorialogs' too")
    return out


def host_error(host: str) -> str | None:
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        return "'observe.grafana_host' must be an IPv4 address of this machine (or 0.0.0.0 for all)"
    return None


def port_error(port: int) -> str | None:
    if 1 <= port <= 65535 and port not in ROOT_ONLY_PORTS:
        return None
    reserved = ", ".join(map(str, ROOT_ONLY_PORTS))
    return f"'observe.grafana_port' must be 1..65535 and not {reserved} (used by the log stack)"


def wanted(components: list[str]) -> list[str]:
    return list(dict.fromkeys(f for c in components for f in COMPONENTS.get(c, ())))


def service(unit_file: str) -> str:
    return unit_file.rsplit(".", 1)[0] + ".service"


def _render(paths: Paths, name: str, grafana: str) -> str:
    text = (paths.share / "observe" / "quadlets" / name).read_text()
    text = text.replace("@GRAFANA@", grafana)
    return text.replace("@SHARE@", str(paths.share)).replace("@ETC@", str(paths.etc))


def _systemctl(*args: str) -> bool:
    return subprocess.run(["systemctl", *args], check=False).returncode == 0


def _grafana_secret(paths: Paths) -> list[str]:
    """Initial admin password: created once, readable by root only, handed to the
    container as a podman secret (Grafana stores it in its DB on first start)."""
    done = []
    pw = paths.etc / "observe" / "grafana-admin-password"
    if not pw.exists():
        pw.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(pw, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_urlsafe(18))
        done.append(f"created Grafana's initial admin password in {pw}")
    if env.which("podman"):
        subprocess.run(
            ["podman", "secret", "create", "--replace", GRAFANA_SECRET, str(pw)],
            check=False,
            capture_output=True,
        )
    return done


def _drive_systemd(names: list[str], *, logs: bool, changed: bool) -> None:
    if changed:
        _systemctl("daemon-reload")
    if names:
        # Also when nothing changed: upgrades from versions without this unit need it.
        # Before the containers start: Grafana downloads its plugin first.
        _systemctl("enable", "--now", DOCKER)
    if not changed:
        return
    if names:
        _systemctl("enable", "--now", FIREWALL)
        _systemctl("restart", *[service(n) for n in names if n.endswith(".container")])
    else:
        _systemctl("disable", "--now", FIREWALL, DOCKER)
    _systemctl("enable" if logs else "disable", "--now", UPLOAD)
    if logs:
        _systemctl("restart", UPLOAD)


def apply(components: list[str], paths: Paths, grafana: str = "127.0.0.1:3000") -> list[str]:
    """Install the chosen components' quadlets and drop-ins, remove the rest."""
    names = wanted(components)
    done: list[str] = []
    changed = False
    for name in names:
        if write_if_changed(paths.quadlet_dir / name, _render(paths, name, grafana)):
            changed = True
            done.append(f"updated {paths.quadlet_dir / name}")
    stale = [f for f in paths.quadlet_dir.glob("spicealert*") if f.name not in names]
    if stale and env.has_systemd():
        _systemctl("stop", *[service(f.name) for f in stale])
    for f in stale:
        f.unlink()
        changed = True
        done.append(f"removed {f}")
    upload_files = {
        paths.systemd_etc / "journal-upload.conf.d" / "spicealert.conf": UPLOAD_CONF,
        paths.systemd_etc / "system" / f"{UPLOAD}.d" / "spicealert.conf": UPLOAD_SERVICE,
    }
    logs = "victorialogs" in components
    for f, text in upload_files.items():
        if logs:
            changed |= write_if_changed(f, text)
        elif f.exists():
            f.unlink()
            changed = True
    if "grafana" in components:
        done += _grafana_secret(paths)
    if env.has_systemd():
        _drive_systemd(names, logs=logs, changed=changed)
    return done


def active(components: list[str]) -> dict[str, bool]:
    names = [n for n in wanted(components) if n.endswith(".container")]
    return {service(n): _systemctl("is-active", "--quiet", service(n)) for n in names}


def grafana_healthy(host: str, port: int, wait: float = 0) -> bool:
    """Whether Grafana answers, trying for `wait` seconds. systemd calls a crash loop active."""
    end = time.monotonic() + wait
    while True:
        conn = http.client.HTTPConnection(host, port, timeout=3)
        try:
            conn.request("GET", "/api/health")
            if conn.getresponse().status == http.client.OK:
                return True
        except (OSError, http.client.HTTPException):
            pass
        finally:
            conn.close()
        if time.monotonic() >= end:
            return False
        time.sleep(2)


def journal_upload_installed() -> bool:
    return Path("/usr/lib/systemd/systemd-journal-upload").exists()
