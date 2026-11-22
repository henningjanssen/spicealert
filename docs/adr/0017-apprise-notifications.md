# 0017: Apprise for notifications beyond the desktop

- Status: accepted
- Date: 2026-11-22

## Context

Desktop notifications only reach someone sitting at the machine. Servers and away-from-keyboard users need ntfy, email, Matrix, Slack, Telegram and the like. Writing a client per service would be our largest and least interesting code.

## Decision

- If `/etc/spicealert/apprise.yml` exists and the `apprise` CLI (Ubuntu package `apprise`, a .deb `Recommends`) is installed, every finding that goes to the desktop is also sent with `apprise -c /etc/spicealert/apprise.yml`.
- The file is in Apprise's own config format, separate from the TOML layers, because it holds secrets: the TOML files are world-readable and shown by `spicealert config`. `doctor` warns when the file is readable by group or others.
- Severity maps to Apprise's notification type (`info`, `warning`, `failure`).

## Consequences

- More than 100 services with no code of ours, configured in a format Apprise documents.
- The same per-run limit applies as for the desktop (five findings plus a summary).
- With the optional alerting stack, Alertmanager has its own receivers; Apprise is the simple path that needs no extra services.

## Alternatives considered

- **Keys in the TOML config:** secrets in world-readable files.
- **Alertmanager only:** needs the optional containers even for a single phone notification.
- **ntfy only:** one service; Apprise covers ntfy and the rest.
