# 0023: Ship an Arch package

- Status: accepted
- Date: 2026-12-29

## Context

Arch packages OpenSnitch (1.7.2, in `extra`), but calls its unit `opensnitchd.service` instead of `opensnitch.service`. Neither Falco nor Tetragon is in its repositories, and Falco has no repository for Arch.

## Decision

- `just package` also builds an `any` package from the same `nfpm.yaml`, and releases attach it.
- The package ships `opensnitch.service` as an alias (a symlink) for `opensnitchd.service`, so our units and commands need no second name. Only enabling needs the real name.
- It shares `/usr/lib/spicealert` and the maintainer scripts with the .rpm ([ADR 0022](0022-rpm-for-fedora.md)). pacman passes them versions such as `0.1.0-1`. Removal also deletes the generated rules and state.
- `install falco` refuses on Arch and points to `install tetragon`, whose release tarball works on any distribution. A Falco you installed yourself is still used.

## Consequences

- If Arch or upstream ever ships its own `opensnitch.service`, pacman reports a file conflict and we drop the alias.
- Arch is a rolling release: OpenSnitch can move to a new version before we have checked its formats.
- CI installs and removes the package in a container, without a running daemon.

## Alternatives considered

- **AUR package:** the usual way on Arch, with updates through AUR helpers. It needs an AUR account and a separate repository to maintain; it can still be added and use the same release.
- **Look up the unit name in Python:** more code, and our systemd units would need both names anyway.
