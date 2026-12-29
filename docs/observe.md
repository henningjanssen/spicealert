# Optional log stack

Without it, history lives in the journal and OpenSnitch's UI:

| What | Command |
|---|---|
| findings | `journalctl -t spicealert` |
| file access (Falco) | `journalctl -t falco` |
| file access (Tetragon) | `journalctl -t tetragon-events` |
| network connections | `journalctl -t opensnitch`, or the OpenSnitch UI |

With it, all of that (the whole journal, in fact) goes into VictoriaLogs, and four Grafana [dashboards](#dashboards) show findings, file access and connections over time. Each part is opt-in:

```sh
sudo apt-get install podman systemd-journal-remote nftables   # Fedora: dnf, same names; Arch: pacman -S podman nftables
spicealert observe enable victorialogs grafana alerting   # or only some of them
spicealert doctor
```

| Component | Runs | Reach it at |
|---|---|---|
| `victorialogs` | VictoriaLogs, fed by `systemd-journal-upload` | `http://127.0.0.1:9428` (root only) |
| `grafana` | Grafana with the VictoriaLogs datasource and the `spicealert` dashboards (needs `victorialogs`) | `http://127.0.0.1:3000` (or your `grafana_port`), user `admin`, initial password in `/etc/spicealert/observe/grafana-admin-password` |
| `alerting` | vmalert (LogsQL rule: warning and critical findings) and Alertmanager (needs `victorialogs`) | receivers in `/etc/spicealert/observe/alertmanager.yml` |

`observe enable` writes `observe.components` to `/etc/spicealert/conf.d/50-local.toml` and runs `apply`. To manage it in a file of your own instead, set `components = ["victorialogs", "grafana"]` under `[observe]` and run `sudo spicealert apply`.

If port 3000 is taken, for example by a dev container, move Grafana: `spicealert observe enable grafana --grafana-port 3001`, or `grafana_port = 3001` under `[observe]`. The other ports are fixed, because the firewall rule covers them.

Grafana listens on 127.0.0.1, so only this machine can reach it. To open it to others, set `--grafana-host` (or `grafana_host`) to one of this machine's IPv4 addresses, or `0.0.0.0` for all of them. Be careful: it is plain HTTP, Grafana gives access to the whole journal, and Podman's published ports can bypass host firewalls such as ufw. An SSH tunnel needs no change here: `ssh -L 3000:127.0.0.1:3000 <this machine>`.

`observe enable` waits up to two minutes until Grafana answers, and `spicealert doctor` checks that too. If it doesn't, look at `journalctl -u spicealert-grafana`.

Expect about 300–500 MB of RAM for all three components. The first start pulls the images.

## Dashboards

| Dashboard | Shows |
|---|---|
| **Overview** | findings, blocked connections and alerts over time; new programs on the network, connections from unusual places, connections by processes that read watched files |
| **Network** | top programs, destinations and ports; what was blocked; the hunting tables below |
| **Files** | top files, programs, parent programs and process chains; new program and file pairs; Falco's alerts that aren't about files |
| **Investigate** | everything about one program, PID, destination or file |

To track something down, start at the Overview and click a program, parent, PID, destination or file in any table. That opens Investigate with the same time range. Tables can be filtered per column.

What the hunting tables are for:

| Table | Can point to |
|---|---|
| Connections from unusual places | malware started from `/tmp`, `/dev/shm`, caches, downloads or a hidden file, or deleted while running |
| Connections by processes that read watched files | a stolen credential leaving the machine |
| Shells, interpreters and transfer tools | reverse shells, download scripts |
| Public addresses without a name | a server address built into the program |
| Steady contacts | a beacon: the same small number of connections every hour |
| New programs, destinations, program and file pairs | anything that wasn't there before |

These are leads, not verdicts: build tools, installers, browsers and update checks show up too. Know the limits:

- "New" means first seen in the selected time range, compared with the last 30 days (how long VictoriaLogs keeps logs). For the first days after installing, nearly everything is new.
- OpenSnitch doesn't log parent processes, so parents are only known for file alerts. Falco's own rules give just the parents' names and no PID, and Tetragon only the direct parent.
- Files and connections are matched by PID, and PIDs get reused. Check the times.
- The dashboards show the raw events, including the routine reads that `spicealert analyze` drops (see [files.md](files.md)).

The dashboards are read-only, because upgrades replace them. To change one, save a copy in Grafana.

## How it works

```mermaid
flowchart LR
  J[(journald)] -- systemd-journal-upload, as root --> V[VictoriaLogs]
  V --> G[Grafana]
  V --> A[vmalert] --> M[Alertmanager] --> R[email, webhook, Telegram, ...]
  F[spicealert-observe-firewall<br/>nft: ports 9428/8880/9093 root only] -.-> V
```

- `apply` copies the Podman quadlet files of the chosen components to `/etc/containers/systemd/spicealert*`, runs `systemctl daemon-reload` and restarts the generated services. It removes the files of components you dropped. Images are pinned by digest.
- The containers share the `spicealert` Podman network. Only VictoriaLogs (9428) and Grafana (3000 by default) are published, both on 127.0.0.1; only Grafana's address can be changed.
- VictoriaLogs, vmalert and Alertmanager have no login, and VictoriaLogs holds the whole journal, which journald normally shows to admins only. `spicealert-observe-firewall.service` therefore loads a small nftables table that rejects connections to ports 9428, 8880 and 9093 from every non-root process on the host. For the same reason `systemd-journal-upload` runs as root through spicealert's drop-in.
- Docker, if it runs on the same machine, usually drops forwarded packets that aren't its own, which would cut the containers off from the internet: Grafana couldn't download its plugin and would restart forever, and Alertmanager couldn't reach your receivers. `spicealert-observe-docker.service` therefore adds two rules for the `spicealert` network to Docker's `DOCKER-USER` chain. It starts and stops with Docker and does nothing without it.
- Grafana has its own login. Its initial admin password is generated once and handed to the container as a podman secret; Grafana keeps it in its database after the first start, so change it in Grafana.
- Alertmanager runs as root inside its container, without capabilities and with a read-only root, so it can read the 0640 config file with your receivers' secrets.

## Removing it

Run `spicealert observe disable victorialogs grafana alerting`, or name only the parts you want to drop. The containers' data volumes (`spicealert-victorialogs`, `spicealert-grafana`, `spicealert-alertmanager`) stay; delete them with `sudo podman volume rm`.

## Not included

- **Falcosidekick UI**, Falco's own web UI: Falco-only, needs Redis, and duplicates the Grafana dashboards.
- **Tetragon UI:** Tetragon has none on plain hosts. `tetra getevents` only streams live events.
- **VictoriaMetrics:** everything here is a log line; counts come from LogsQL.
