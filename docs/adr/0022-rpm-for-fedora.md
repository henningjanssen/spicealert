# 0022: Ship an .rpm for Fedora, but no Flatpak

- Status: accepted
- Date: 2026-12-29

## Context

Fedora users couldn't install spicealert. Fedora 45 and openSUSE Tumbleweed don't package OpenSnitch, but OpenSnitch publishes RPMs with its releases (1.8.0; spicealert was written against Ubuntu's 1.6). Fedora's `site-packages` path contains the Python version.

## Decision

- `just package` also builds a `noarch` .rpm from the same `nfpm.yaml`, and releases attach it.
- It requires `opensnitch` and `opensnitch-ui` (>= 1.6), which users install from upstream's release, and `python3-grpcio`, which upstream's UI needs but doesn't declare.
- The Python package goes to `/usr/lib/spicealert`, which `bin/spicealert` adds to its path, so one .rpm works for every Python version.
- The maintainer scripts serve both formats. rpm has no purge, so removing the package also removes the generated rules and state.
- `install falco` uses Falco's rpm repo when dnf is the package manager, with the same pinned key.
- Presets list Fedora's program paths next to Ubuntu's.

## Consequences

- We now depend on OpenSnitch's 1.6 and 1.8 formats. Rule JSON, list files, CSV log and UI settings are compatible. 1.8 has its own nftables table, `opensnitch`; our forward rules stay in `inet mangle`, which the daemon creates from `system-fw.json`.
- OpenSnitch doesn't update through dnf on Fedora.
- CI installs and removes the .rpm in a container, without a running daemon. Check a release on a real Fedora system.

## Alternatives considered

- **Flatpak:** still no, for the reasons in [ADR 0009](0009-deb-packaging.md). A Flatpak can't install system units, a system user or files in `/etc/opensnitchd`, and it can't depend on the daemon.
- **One .rpm per Fedora release, with `site-packages`:** more artifacts, and each breaks on the next Python version.
- **openSUSE:** not tested; package names differ and OpenSnitch is not in its repositories either.
