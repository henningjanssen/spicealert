# 0010: Pin everything exactly; Dependabot for updates

- Status: superseded by 0018 (pinning stays, Renovate replaces Dependabot)
- Date: 2026-11-22

## Context

Unpinned tools and actions make builds non-reproducible and open a supply-chain path.

## Decision

- Dev tools: `==` pins in `pyproject.toml`, with hashes in `uv.lock` (`uv sync --locked` in CI). uv and nfpm: exact versions in `mise.toml`, with checksums in `mise.lock`.
- GitHub Actions are pinned by commit SHA, with a `# vX.Y.Z` comment. Runners use a fixed image (`ubuntu-24.04`, `ubuntu-26.04`).
- **Dependabot** (`.github/dependabot.yml`) updates the `uv` and `github-actions` ecosystems weekly and groups the updates. Commit prefixes are `chore(deps)` and `ci(deps)`, which fit Conventional Commits.

## Consequences

- Dependabot has no mise ecosystem, so **the uv and nfpm pins in `mise.toml` are bumped by hand**, with `mise lock` refreshing the checksums afterwards. Check them when cutting a release.
- Runtime dependencies come from the Ubuntu archive and are deliberately not pinned. Ubuntu's security updates apply to them.

## Alternatives considered

- **Renovate:** it also covers mise, but needs an app or self-hosting. Dependabot was preferred because it is built into GitHub.
