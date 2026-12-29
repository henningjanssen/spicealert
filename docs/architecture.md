# Architecture

spicealert does not inspect packets or file access. OpenSnitch and Falco or Tetragon do that; spicealert configures them and reacts to what they log. The file side is described in [files.md](files.md).

## Components

```mermaid
flowchart LR
  subgraph config[Configuration]
    D[/usr/share/spicealert/defaults.toml/]
    E[/etc/spicealert/spicealert.toml + conf.d/]
    U[/~/.config/spicealert/]
  end
  CLI[spicealert CLI]
  subgraph os[OpenSnitch]
    R[/etc/opensnitchd/rules/spicealert-*.json/]
    C[/default-config.json/]
    DM[opensnitchd]
    UI[opensnitch-ui]
  end
  L[/var/lib/spicealert/lists/]
  J[(journald)]
  SRC[source plugins]
  AN[analyzer plugins]
  N[desktop notifications]

  D & E & U --> CLI
  CLI -- apply --> R & C
  CLI -- user-init --> UI
  SRC -- update --> L
  L --> DM
  R --> DM
  C --> DM
  DM <-- gRPC popups --> UI
  DM -- CSV via syslog --> J
  J -- analyze --> AN
  AN -- findings --> CLI
  CLI --> N & J
```

| Unit | Runs | Does |
|------|------|------|
| `spicealert apply` | on install, after `exclude`/`mode` | writes rules, patches daemon config |
| `spicealert-update.timer` | daily | sources → `/var/lib/spicealert/lists/{domains,ips,nets}/<source>.txt` (the daemon reloads lists by itself) |
| `spicealert-analyze.timer` | every minute | new journal events → analyzers → journal + notifications |
| `spicealert user-init` | once per user | UI popup defaults, autostart |

## Containers and VMs

Forwarded traffic doesn't pass the host's `output` hook, which is the only one OpenSnitch queues by itself. `apply` therefore adds three rules per bridge pattern to OpenSnitch's own `system-fw.json`, in the `inet mangle forward` chain. Each one is tagged `spicealert:` in its `Description`, and rules without that tag are left alone.

```mermaid
flowchart LR
  C[container 172.17.0.2] -- docker0 --> F{{inet mangle forward}}
  F -- iif = oif = bridge --> A[accept: stays on the bridge]
  F -- udp sport 53 to bridge --> Q1[queue 0: daemon learns IP → name]
  F -- ct state new from bridge --> Q2[queue 0: rules, blocklists, popup, log]
  Q2 --> NAT[docker's own filter/nat chains run afterwards]
```

- `InterceptUnknown` is set to `true`. Without it the daemon passes connections it can't map to a host process without logging them, and in strict mode it drops them silently.
- With eBPF, OpenSnitch can often still find the container's process, because the kprobes see every network namespace. Otherwise the connection appears as unknown and is decided by destination.
- At analyze time `containers.py` maps `src_ip` to a container name with `docker`/`podman inspect`.

## How one connection is decided

OpenSnitch sorts rules by name. The first rule that matches and either denies or has `precedence` wins. Otherwise the last matching allow wins. If no rule matches, the UI asks.

```mermaid
flowchart TD
  A[program opens a new connection] --> B{spicealert-deny-blocklist-*<br/>matches?}
  B -- yes --> X[deny, logged] --> H[blocklist-hits analyzer<br/>notifies within a minute]
  B -- no --> C{allow rule matches?<br/>spicealert-allow-*, spicealert-u&lt;uid&gt;-allow-*, your UI rules}
  C -- yes --> OK[allow, logged, no popup]
  C -- no --> P{UI connected?}
  P -- yes --> Q[popup] --> Q2{answered within popup_timeout?}
  Q2 -- yes --> Ans[your choice, optionally saved as a rule]
  Q2 -- no --> Def[UI default action:<br/>allow in popup mode, deny in strict]
  P -- no --> DD[daemon DefaultAction]
```

Because deny rules return immediately, an exclusion can never hide a blocklist hit. The only way around one is an allow rule with `precedence` that sorts before `spicealert-deny-*`, which would be a deliberate user choice.

## Configuration layering

```mermaid
flowchart LR
  A[defaults.toml] --> B[spicealert.toml] --> C[conf.d/*.toml<br/>lexical] --> D[user spicealert.toml] --> E[user conf.d/*.toml]
  D -. only notify, snooze_until, net.popup_timeout, net.exclude .-> M
  C --> M[merged Config]
```

- Scalars: the last value wins.
- Lists: entries accumulate; `"!x"` removes `x`.
- User `exclude` entries go to `user_exclude` and become rules scoped to that uid.

`spicealert config` shows each value together with the files it came from.

## `apply`

```mermaid
sequenceDiagram
  participant U as admin
  participant N as spicealert apply
  participant F as /etc/opensnitchd
  participant D as opensnitchd
  U->>N: sudo spicealert apply
  N->>N: load + validate all system layers
  alt any error
    N-->>U: file:line errors, nothing written
  else valid
    N->>F: write changed spicealert-*.json, delete stale ones (own scope only)
    F-->>D: daemon reloads rule files itself (on write events, not on renames)
    N->>F: patch default-config.json (DefaultAction, syslog CSV logger)
    N->>D: systemctl try-restart (only if config changed)
  end
```

## `analyze`

```mermaid
sequenceDiagram
  participant T as timer
  participant N as spicealert analyze
  participant J as journald
  participant P as analyzer (as user spicealert)
  T->>N: every minute
  N->>J: journalctl SYSLOG_IDENTIFIER=opensnitch --cursor-file
  J-->>N: CSV lines since last run
  N->>N: drop routine file reads (files.is_routine), add program (script name)
  N->>P: JSON lines on stdin
  P-->>N: severity<TAB>message
  N->>J: logger -t spicealert
  N->>N: notify-send to notify_users with a session (max 5 per run)
```

## Upstream formats we depend on

Pinned to OpenSnitch 1.6, the version in Ubuntu 26.04 (24.04 only has 1.5.8). On Fedora users install upstream's 1.8 RPMs, and Arch has 1.7; the formats below are compatible ([ADR 0022](adr/0022-rpm-for-fedora.md), [ADR 0023](adr/0023-arch-package.md)). Re-check these on upgrade:

| What | Upstream source | Our code |
|------|-----------------|----------|
| rule JSON | `daemon/rule/rule.go`, `operator.go` | `rules.py` |
| list file formats (domains: hosts format, `*.*` glob, dotfiles ignored) | `daemon/rule/operator_lists.go` | `plugins.write_lists` |
| syslog logger: `csv` or `rfc5424` only, tag `opensnitch` | `daemon/log/loggers/syslog.go` | `opensnitch.SYSLOG_LOGGER` |
| CSV field order | `daemon/log/formats/csv.go` | `journal.parse_csv` |
| UI settings keys, action indexes | `ui/opensnitch/config.py` | `opensnitch.patch_ui_settings` |
| system firewall JSON (`ct`, `iifname`, `queue num 0`, iface wildcards) | `daemon/firewall/nftables/parser.go`, `exprs/` | `opensnitch.forward_rules` |
| unattributed packets: default action unless `InterceptUnknown` | `daemon/main.go` `onPacket`, `conman/connection.go` | `patch_daemon_config` |
