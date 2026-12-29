# 0016: Optional log stack as Podman quadlets, opt-in per component

- Status: accepted
- Date: 2026-11-22

## Context

The journal and OpenSnitch's UI show recent history, but there is no single view across network and file events, and no history UI for Falco or Tetragon. Grafana, VictoriaLogs and Alertmanager were requested as optional parts, chosen by the user.

## Decision

- `observe.components` lists any of `victorialogs`, `grafana` and `alerting` (vmalert + Alertmanager). Grafana and alerting need VictoriaLogs. The default is none. `spicealert observe enable|disable <component>...` edits the list and runs `apply`; it names missing distro packages but doesn't install them.
- Each component is a set of **Podman quadlet** files shipped in the .deb and copied by `apply` into `/etc/containers/systemd`, so systemd runs them like any other service. Images are pinned by tag and digest; Renovate updates both.
- The journal reaches VictoriaLogs through **`systemd-journal-upload`** (its `/insert/journald` endpoint), so there is no log shipper of ours or a third party's. Everything already goes through journald (ADR 0015).
- **Security:** VictoriaLogs, vmalert and Alertmanager have no authentication, and VictoriaLogs holds the whole journal. An nftables table (`spicealert-observe-firewall.service`) rejects connections to their ports from non-root processes on the host, and `systemd-journal-upload` runs as root through a drop-in so it still gets through. Containers talk to each other inside their own network namespaces, which the host's output hook doesn't see. Grafana keeps its own login, with a generated initial password handed over as a podman secret.
- **Docker on the same machine** drops forwarded packets, and an accept in Podman's nftables table can't override that. `spicealert-observe-docker.service` adds two tagged accept rules for the stack's bridge to `DOCKER-USER`, the chain Docker reserves for this. The rules are bound to Docker's start, because the chain only exists then.
- Not shipped: VictoriaMetrics (no metrics needed), Falcosidekick UI (Falco-only, needs Redis), and any Tetragon UI (none exists for plain hosts).

## Consequences

- Nothing runs unless asked. With all components, expect about 300–500 MB of RAM.
- The dashboards are the same for both file engines and show network events too. They parse the raw log lines in LogsQL at query time, so nothing has to be stored twice.
- The whole journal is copied, not only spicealert's events. That's what makes it a general log view, and why access is restricted.
- With Docker, the stack's containers can also reach Docker's networks, because `DOCKER-USER` comes before Docker's own isolation rules.
- Root processes on the host can read VictoriaLogs. Access for non-root users would need an authenticating proxy; that's not built.
- `systemd-journal-upload` loses its DynamicUser sandbox. It already has read access to the journal.

## Alternatives considered

- **docker compose / podman compose:** another tool and file format; quadlets are plain systemd units.
- **Loki instead of VictoriaLogs:** heavier, and needs a log shipper (Promtail/Alloy) instead of journal-upload.
- **Basic auth on VictoriaLogs:** `systemd-journal-upload` would need the password in a config file readable by its dynamic user, which means everyone.
- **Grafana alerting instead of vmalert + Alertmanager:** fewer containers, but alerting was asked for as a separate choice, and Alertmanager's receivers are its strength.
