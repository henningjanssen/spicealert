# 0018: Renovate for every pinned dependency

- Status: accepted
- Date: 2026-11-22

## Context

ADR 0010 pins everything exactly and used Dependabot for updates. spicealert has more pins than netalert had, and Dependabot covers only some of them: `mise.toml` (uv, nfpm), the container images in the observe quadlets, the Tetragon release in `install.py` and the Grafana plugin version are invisible to it.

## Decision

- Use **Renovate** (`renovate.json`) for all of them and drop `.github/dependabot.yml`. Exact pins and lock hashes stay as in ADR 0010.
- Built-in managers: `pep621` (pyproject.toml + `uv.lock`), `github-actions` (pinned by SHA via `config:best-practices`), `mise` (`mise.toml` + `mise.lock`), `quadlet` (image tag + digest).
- Custom managers: the `# renovate:` comment above `TETRAGON_VERSION` (GitHub releases), and the Grafana plugin in the Grafana quadlet (a custom datasource on grafana.com's plugin API).
- `minimumReleaseAge: 7 days`, no schedule window (`at any time`, also for lockfile maintenance), so every Renovate run may open PRs; the hourly cadence comes from whatever runs Renovate. Grouped PRs per ecosystem; `chore(deps)` and `ci(deps)` commit prefixes, which fit Conventional Commits.
- `exclude-newer = "7 days"` in `[tool.uv]` applies the same wait to everything uv resolves, including indirect packages during lockfile maintenance, which `minimumReleaseAge` does not cover. Keep the two values equal.
- `renovate-config-validator` and `renovate --platform=local --dry-run=extract` (pinned Renovate version) check the config locally.

## Consequences

- One bot and one dashboard issue for all updates, including the ones that were by hand before.
- Renovate is a GitHub App (Mend) or self-hosted, not built into GitHub.
- Refreshing `mise.lock` runs `mise lock`, which Renovate treats as unsafe execution: a self-hosted Renovate must allow it (`allowedUnsafeExecutions: ["mise"]`). On the hosted app, refresh `mise.lock` by hand on those PRs (`mise lock`).
- A Tetragon bump needs new SHA-256 pins in the same PR (`just tetragon-digests`); the PR body says so, and the smoke test fails otherwise (ADR 0014).

## Alternatives considered

- **Keep Dependabot and bump the rest by hand:** four kinds of pins nobody would watch.
- **Dependabot plus Renovate:** two bots, duplicate PRs for uv and actions.
