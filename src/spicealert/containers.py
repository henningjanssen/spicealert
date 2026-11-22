"""Map container IPs to names, so forwarded connections say which container made them."""

from __future__ import annotations

import subprocess
from collections.abc import Iterable
from typing import Any

from spicealert.env import which

# One line per container: "<name> <ip> <ip> ..." (IPv4 and IPv6 of every network)
FORMAT = "{{.Name}}{{range .NetworkSettings.Networks}} {{.IPAddress}} {{.GlobalIPv6Address}}{{end}}"


def parse_inspect(output: str, engine: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for line in output.replace("<no value>", "").splitlines():
        name, *ips = line.split() or [""]
        if not ips:
            continue
        label = f"{engine}:{name.lstrip('/')}"
        found.update(dict.fromkeys(ips, label))
    return found


def ip_map() -> dict[str, str]:
    """IP -> "docker:<name>" / "podman:<name>" for running containers. Best effort: an
    engine that is missing, not running, or slow just contributes nothing."""
    found: dict[str, str] = {}
    for engine in ("docker", "podman"):
        if not which(engine):
            continue
        try:
            ids = subprocess.run(
                [engine, "ps", "-q"], capture_output=True, text=True, timeout=10, check=True
            ).stdout.split()
            if ids:
                out = subprocess.run(
                    [engine, "inspect", "--format", FORMAT, *ids],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=True,
                )
                found |= parse_inspect(out.stdout, engine)
        except (subprocess.SubprocessError, OSError):
            continue
    return found


def annotate(events: Iterable[dict[str, Any]], mapping: dict[str, str]) -> list[dict[str, Any]]:
    """Add "container" (empty for host processes) to every event."""
    return [{**e, "container": mapping.get(str(e.get("src_ip", "")), "")} for e in events]
