# Optional log stack

Without it, history lives in the journal and OpenSnitch's UI:

| What | Command |
|---|---|
| findings | `journalctl -t spicealert` |
| file access (Falco) | `journalctl -t falco` |
| file access (Tetragon) | `journalctl -t tetragon-events` |
| network connections | `journalctl -t opensnitch`, or the OpenSnitch UI |

With it, all of that (the whole journal, in fact) goes into VictoriaLogs, and one Grafana dashboard shows findings, file access and connections over time. Each part is opt-in:

```toml
# /etc/spicealert/conf.d/20-observe.toml
[observe]
components = ["victorialogs", "grafana", "alerting"]
```

| Component | Runs | Reach it at |
|---|---|---|
| `victorialogs` | VictoriaLogs, fed by `systemd-journal-upload` | `http://127.0.0.1:9428` (root only) |
| `grafana` | Grafana with the VictoriaLogs datasource and the `spicealert` dashboard (needs `victorialogs`) | `http://127.0.0.1:3000`, user `admin`, initial password in `/etc/spicealert/observe/grafana-admin-password` |
| `alerting` | vmalert (LogsQL rule: warning and critical findings) and Alertmanager (needs `victorialogs`) | receivers in `/etc/spicealert/observe/alertmanager.yml` |

Then:

```sh
sudo apt install podman systemd-journal-remote nftables   # Fedora: dnf, same names; Arch: pacman -S podman nftables
sudo spicealert apply
spicealert doctor
```

Expect about 300–500 MB of RAM for all three components. The first start pulls the images.

## How it works

```mermaid
flowchart LR
  J[(journald)] -- systemd-journal-upload, as root --> V[VictoriaLogs]
  V --> G[Grafana]
  V --> A[vmalert] --> M[Alertmanager] --> R[email, webhook, Telegram, ...]
  F[spicealert-observe-firewall<br/>nft: ports 9428/8880/9093 root only] -.-> V
```

- `apply` copies the Podman quadlet files of the chosen components to `/etc/containers/systemd/spicealert*`, runs `systemctl daemon-reload` and restarts the generated services. It removes the files of components you dropped. Images are pinned by digest.
- The containers share the `spicealert` Podman network. Only VictoriaLogs (9428) and Grafana (3000) are published, on 127.0.0.1.
- VictoriaLogs, vmalert and Alertmanager have no login, and VictoriaLogs holds the whole journal, which journald normally shows to admins only. `spicealert-observe-firewall.service` therefore loads a small nftables table that rejects connections to ports 9428, 8880 and 9093 from every non-root process on the host. For the same reason `systemd-journal-upload` runs as root through spicealert's drop-in.
- Grafana has its own login. Its initial admin password is generated once and handed to the container as a podman secret; Grafana keeps it in its database after the first start, so change it in Grafana.
- Alertmanager runs as root inside its container, without capabilities and with a read-only root, so it can read the 0640 config file with your receivers' secrets.

## Removing it

Set `components = []` and run `sudo spicealert apply`. The containers' data volumes (`spicealert-victorialogs`, `spicealert-grafana`, `spicealert-alertmanager`) stay; delete them with `sudo podman volume rm`.

## Not included

- **Falcosidekick UI**, Falco's own web UI: Falco-only, needs Redis, and duplicates the Grafana dashboard.
- **Tetragon UI:** Tetragon has none on plain hosts. `tetra getevents` only streams live events.
- **VictoriaMetrics:** everything here is a log line; counts come from LogsQL.
