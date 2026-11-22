# 0006: Python CLI with only the standard library, git-style extension

- Status: accepted
- Date: 2026-11-22

## Context

The CLI parses config, generates JSON, edits INI files, parses logs and runs subprocesses. A single bash script would grow hard to read, and bash can't parse TOML safely.

## Decision

- Python 3.12+ using only the standard library (argparse, tomllib, json, configparser, subprocess). It is packaged as `spicealert` in `dist-packages`.
- `python3` is already a dependency of `python3-opensnitch-ui`, so this adds nothing.
- There is one module per concern and one thin function per subcommand (`commands.py`).
- Any `spicealert-<name>` on PATH runs as `spicealert <name>`, like git.

## Consequences

- There are no PyPI runtime dependencies, so the .deb stays `arch: all` and depends only on archive packages.
- Strict typing (`mypy --strict`) and real unit tests are possible.

## Alternatives considered

- **Bash split into `spicealert-<cmd>` scripts:** readable per file, but parsing JSON, TOML and INI needs extra tools, and config safety is hard.
- **Go single binary:** good typing, but needs a build step and per-arch packages, and is more code than the job needs.
