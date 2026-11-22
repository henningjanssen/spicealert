# 0014: An `install` subcommand instead of bundling the engines

- Status: accepted
- Date: 2026-11-22

## Context

Neither file engine is in the Ubuntu archive, so the .deb cannot `Depends:` on them. Falco publishes a signed apt repo. Tetragon publishes only release tarballs with an `install.sh`. Tetragon's license keeps its binary out of our .deb, and bundling it would also make the package architecture-specific and 90 MB larger.

## Decision

- `sudo spicealert install falco|tetragon` installs the engine, sets `files.engine` in `conf.d/50-local.toml` and runs `apply`.
- **Falco:** download the signing key and refuse it unless its fingerprint matches the one pinned in `install.py`. Then add `falcosecurity.list` with `signed-by=`, install `falco` with `FALCO_DRIVER_CHOICE=modern_ebpf`, and enable `falco-modern-bpf.service`. Upgrades come with `apt upgrade`.
- **Tetragon:** download the release pinned in `install.py`, check it against SHA-256 digests pinned next to the version (not against a checksum file from the same server), extract it with tarfile's `data` filter, and run its own `install.sh`. Upgrades are a spicealert release with new pins (Renovate proposes the version, `just tetragon-digests` prints the digests).
- The .deb stays `arch: all` and only `Recommends: gpg`.

## Consequences

- Installing an engine is one command, and the trust decision is visible in code review: a key or digest change shows up in a diff.
- When Falco rotates its signing key, `install falco` refuses until spicealert pins the new fingerprint. Existing installs keep working, because apt already has the keyring.
- A Renovate bump of `TETRAGON_VERSION` fails the smoke test until the digests are updated in the same PR.
- `install.sh` runs as root. That's inherent in Tetragon's install path; the digest check is what makes it the file we reviewed.

## Alternatives considered

- **Document the manual steps only:** more room for mistakes (unverified keys, unpinned versions).
- **Verify Tetragon against its published `.sha256sum`:** that comes from the same place as the tarball, so it protects against corruption, not tampering.
- **A separate .deb that downloads Tetragon in postinst:** network access in maintainer scripts is fragile and frowned upon.
