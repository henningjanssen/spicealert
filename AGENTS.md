# AGENTS.md

Guide for humans and coding agents working on spicealert. Read this before you change anything.

## What this is

spicealert is a thin layer over existing monitors: OpenSnitch 1.6 (Ubuntu package `opensnitch`; upstream's 1.8 RPMs on Fedora, 1.7 on Arch) for network connections, and Falco or Tetragon for sensitive-file access. It turns a layered TOML config into their rule files and patches their config. It also runs blocklist and analyzer plugins and sends notifications. The engines do the actual interception; OpenSnitch provides the UI. Don't rebuild what they already do. See [docs/architecture.md](docs/architecture.md).

## Repo map

| Path | Responsibility |
|------|----------------|
| `src/spicealert/cli.py` | argparse, dispatch, `spicealert-<name>` fallback from PATH |
| `src/spicealert/commands.py` | one thin function per subcommand, no business logic |
| `src/spicealert/config.py` | layer discovery, validation (`file:line` problems), merge, presets/plugins lookup, drop-in writer |
| `src/spicealert/rules.py` | OpenSnitch rule JSON, `sync()` of spicealert-owned rule files |
| `src/spicealert/opensnitch.py` | patch `default-config.json` and the UI's `settings.conf` |
| `src/spicealert/journal.py` | read events from journald by syslog identifier; OpenSnitch's CSV parser |
| `src/spicealert/watch.py` | engine-neutral file model: watch/readers presets, `files.*` validation, `Rule`s, lockout guard |
| `src/spicealert/files.py` | pick the file engine, sync its files, event parsers |
| `src/spicealert/falco.py` | Falco rules + config drop-in, alert parser |
| `src/spicealert/install.py` | `install falco` (apt or rpm repo, pinned key fingerprint) and `install tetragon` (pinned release + sha256) |
| `src/spicealert/observe.py` | optional log stack: quadlets, journal-upload drop-ins, Grafana secret |
| `src/spicealert/tetragon.py` | Tetragon TracingPolicies (selector limits), export allowlist, event parser |
| `src/spicealert/plugins.py` | run plugins, clean source output, write lists, parse findings |
| `src/spicealert/program.py` | name the script behind an interpreter, for alerts |
| `src/spicealert/notify.py` | journal + desktop notifications |
| `src/spicealert/containers.py` | container IP → name (docker/podman inspect) for analyzer events |
| `src/spicealert/env.py` | paths (all overridable by env vars) and host probes |
| `src/spicealert/completions/` | bash/zsh/fish scripts, shipped as package data and to vendor dirs |
| `share/` | `/usr/share/spicealert`: defaults, presets, shipped plugins |
| `etc/` | `/etc/spicealert`: conffiles |
| `packaging/`, `nfpm.yaml`, `systemd/` | the .deb, the .rpm and the Arch package (same scripts: dpkg passes words, rpm counts, pacman versions) |
| `tests/` | pytest; everything runs unprivileged in `tmp_path` |
| `bench/` | performance benchmark in a throwaway VM (`just bench`); source of the numbers in the README |
| `docs/adr/` | decisions and why; `docs/ideas/` for things not built yet |

## Invariants (don't break these)

1. **spicealert owns only what it tags**: `spicealert-*` rule files, the system-firewall rules whose `Description` starts with `spicealert:`, `spicealert.yaml` in Falco's `rules.d`/`config.d`, `spicealert-*.yaml` plus `export-allowlist` in Tetragon's `tetragon.tp.d`/`tetragon.conf.d`, `spicealert*` quadlets in `/etc/containers/systemd`, `spicealert.conf` journal-upload drop-ins, and the rules commented `spicealert-observe` in Docker's `DOCKER-USER` chain. For rule files, scope `system` owns `spicealert-*` except `spicealert-u<uid>-*`, and scope `u<uid>` owns its own. Never touch other files there.
2. **The user layer is whitelisted** (`Key.user` in `config.SCHEMA`). Root reads user files with `trusted=False`, which skips symlinks and files the user doesn't own.
3. **The runtime uses the standard library only.** The packages depend on distro packages (on Fedora also upstream's OpenSnitch RPMs), never PyPI. Dev tools are pinned exactly in `pyproject.toml`/`uv.lock` and `mise.toml`/`mise.lock`.
4. **`apply` refuses to write anything if validation fails.**
5. **Writes are atomic.** Write a dotfile temp and then rename it; the daemon ignores dotfiles.
6. **Plugins run unprivileged** (`setpriv` to user `spicealert`) with a minimal env and a timeout.
7. **All paths come from `env.Paths`**, so tests can run against a temp tree.

## How to…

- **Add a config key:** add the dotted name (`net.x`, top-level for shared keys) to `config.SCHEMA`, a field named `config.attr(key)` to `Config`, and a per-entry validator to `config.ENTRY_CHECKS` for lists of tables. Files use TOML tables (`[net]`); drop-ins written by commands use dotted keys.
- **Add a subcommand:** add a parser in `cli.build_parser` (grouped ones under `net`), a `case` in `cli.dispatch`, and a `cmd_*` in `commands.py` that calls module functions. Completion picks it up via `__complete commands`. Add a test in `tests/test_cli.py`.
- **Add an exclusion preset:** add `share/presets/exclude/<name>.toml` with `description` and `regex`. The regex must use syntax that is valid in both Go and Python and match the full `process.path`, anchored with `^…$`. Add the real paths to `tests/test_rules.py`.
- **Add a source or analyzer:** read [docs/plugins.md](docs/plugins.md). Put it in `share/plugins/<kind>/`, make it executable, and add a test.
- **Add a watch or readers preset:** add `share/presets/{watch,readers}/<name>.toml` (format in [docs/files.md](docs/files.md)); `tests/test_watch.py` checks every shipped preset. Program paths must be the resolved executable, on Ubuntu, Fedora and Arch (on the last two `/usr/sbin` is a symlink to `/usr/bin`).
- **Bump a container image:** change the tag and digest in `share/observe/quadlets/*.container` (Renovate does this). `tests/test_observe.py` insists on a digest.
- **Change a dashboard:** edit it in Grafana (save a copy), export the JSON to `share/observe/grafana/dashboards/` and keep its `uid`. The hidden variables `net` and `files` turn log lines into fields; they are the same in every dashboard, and `net` mirrors `journal.parse_csv` (`tests/test_observe.py` checks both).
- **Bump Tetragon:** change `install.TETRAGON_VERSION` and paste the output of `just tetragon-digests <version>` into `TETRAGON_SHA256`. The smoke job installs it for real.
- **Measure performance:** `just bench [stage...]` (needs KVM, qemu and xorriso; stages in `bench/guest.py`). Shipped analyzers are picked up automatically. Update the README's numbers from a full run.
- **Change OpenSnitch interaction:** check the 1.6 sources first. The formats in `rules.py`, `journal.py` and `opensnitch.py` cite the upstream files they mirror.

## Workflow

```sh
mise install && uv sync
lefthook install
just check               # must pass before every commit
just fmt                 # formatters
just package
```

- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat(rules): …`, `fix: …`, `docs: …`); the commit-msg hook checks this.
- Dependency updates come from Renovate (`renovate.json`, ADR 0018). Check a config change with `npx --package renovate@<pinned> -- renovate-config-validator --strict renovate.json`.
- For a decision that someone could reasonably have made differently, add an ADR (copy `docs/adr/0000-template.md`).
- Keep the docs in sync with your change: README for users, this file for contributors.
