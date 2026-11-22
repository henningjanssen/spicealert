# 0003: Blocklists and script plugins instead of built-in detection

- Status: accepted
- Date: 2026-11-22

## Context

"Suspicious" needs a signal. Threat feeds are a strong, cheap signal. Anomaly detection depends heavily on each environment, and if we built one it would be our biggest piece of code.

## Decision

- **Real-time:** OpenSnitch `lists` rules (domains, IPs, nets) fed by **source plugins**, refreshed daily. The defaults are hagezi TIF mini (malware, phishing and C2 domains), abuse.ch Feodo Tracker (botnet C2 IPs) and Spamhaus DROP (hijacked netblocks).
- **After the fact:** **analyzer plugins** read new connections every minute and print findings. We ship `blocklist-hits`, `rare-port` and `new-country` as working examples.
- Plugins are executables with a stdin/stdout contract (docs/plugins.md), and they run unprivileged.

## Consequences

- Anyone can add detection logic in any language without touching spicealert.
- Analyzers cannot block; only rules can. Real-time plugin decisions are an idea (docs/ideas/realtime-plugins.md).
- Domain lists match exactly, so subdomains of listed domains are not caught.
- FireHOL level1 was rejected as a default because it contains private ranges and would block the LAN. URLhaus and ThreatFox hostfiles were discontinued (HTTP 410).

## Alternatives considered

- **ML or statistical scoring inside spicealert:** environment-specific, hard to test, and lots of code.
- **Analyzers reading the UI's SQLite DB:** tied to one user's UI; see ADR 0008.
