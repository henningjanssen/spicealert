# 0001: Build on OpenSnitch

- Status: accepted
- Date: 2026-11-22

## Context

We need to know which program opens each outbound connection, alert on unusual or suspicious destinations, exempt trusted programs, and offer a UI to browse traffic by host, program, port and user. The requirement was to prefer existing tools over our own code, and to target Ubuntu, WSL2 included.

## Decision

Use OpenSnitch from the Ubuntu archive (`opensnitch`, `python3-opensnitch-ui`). spicealert only generates its configuration and reacts to its logs.

## Consequences

- OpenSnitch provides per-process attribution (eBPF or /proc), interactive popups, rules with per-user matching, blocklist operators and a mature Qt UI. We write none of that.
- We depend on OpenSnitch 1.6 formats (see the table in architecture.md) and must re-check them on upgrades.
- The UI is a desktop app, not a web UI. Remote viewing works by pointing the daemon at a UI on another machine over gRPC TCP.

## Alternatives considered

- **Portmaster:** polished UI, but it isn't in the Ubuntu archive, it is a much bigger stack (its own DNS resolver, SPN), and it has a commercial focus.
- **Suricata/Zeek + a dashboard:** network-level detection without program attribution, and heavy for a desktop.
- **Writing our own collector (eBPF/conntrack) and UI:** the most code and the most risk, against the explicit preference for existing tools.
- **Little Snitch:** macOS only.
