# 0004: Support WSL2 with explicit checks

- Status: accepted
- Date: 2026-11-22

## Context

WSL2 runs a Microsoft kernel, often without systemd, and shows GUIs through WSLg.

## Decision

- `spicealert doctor` checks for systemd, NFQUEUE, eBPF/kprobes and WSLg, and prints the fix for each problem (for example `[boot] systemd=true` in `/etc/wsl.conf`).
- Without kprobes on WSL, `apply` sets `ProcMonitorMethod: proc`.
- When systemd is missing, postinst warns instead of failing, so the package can still be installed and fixed afterwards.
- `user-init` starts the UI from `~/.profile`, because WSL has no desktop session to run XDG autostart entries.

## Consequences

- Only Linux processes inside WSL are monitored, never Windows programs. The README says so.
- A kernel without NFQUEUE cannot be fixed from inside WSL. We report it and do no more.

## Alternatives considered

- **Windows-side monitoring:** out of scope; a different product.
