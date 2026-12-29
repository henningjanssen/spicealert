# 0009: Ship a .deb built with nfpm

- Status: accepted (an .rpm was added by 0022)
- Date: 2026-11-22

## Context

spicealert installs systemd units, a system user, conffiles in /etc and rule files for a system daemon, and it depends on archive packages.

## Decision

- Build one `arch: all` .deb with nfpm (`nfpm.yaml`) and attach it to GitHub releases on `v*` tags.
- It `Depends:` on `opensnitch`, `python3-opensnitch-ui`, `python3 (>= 3.12)`, `curl` and `util-linux`.
- The maintainer scripts create the system user (sysusers.d), run `apply` and enable the timers. On purge they remove only `spicealert-*` rules and the state directory.
- `just install` builds and installs from a checkout, so there is no separate install script.

## Consequences

- apt resolves the dependencies, `/etc/spicealert` survives upgrades as conffiles, and removal is clean.
- Per-user setup can't run from postinst (which runs as root, with no user), hence `spicealert user-init`.

## Alternatives considered

- **rpm:** nfpm can build one from the same file, but paths, presets and tests are Ubuntu-only. Done later, see [ADR 0022](0022-rpm-for-fedora.md).
- **Flatpak, snap, AppImage:** sandboxed or self-contained formats can't depend on a system daemon, install systemd units or write `/etc/opensnitchd/rules`.
- **install.sh:** no clean uninstall or upgrade path, and it duplicates what dpkg does.
