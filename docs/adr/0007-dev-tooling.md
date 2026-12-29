# 0007: Dev tooling: uv first, mise for the rest, just, lefthook

- Status: accepted (just and lefthook moved to mise by 0021)
- Date: 2026-11-22

## Context

We want reproducible, exactly pinned dev tools with a single setup step, the same locally and in CI.

## Decision

- **uv** manages Python, the venv and every dev tool that is on PyPI: ruff, mypy, pytest, pytest-cov, shellcheck-py, shfmt-py, pymarkdownlnt, rust-just and lefthook. They are pinned with `==` in `pyproject.toml` and hash-locked in `uv.lock`. uv is also the single source of the version (`uv version`).
- **mise** pins only what uv can't provide, uv itself and nfpm, with checksums in `mise.lock`.
- **just** is the task runner (`lint`, `fmt`, `test`, `check`, `package`, `install`).
- **lefthook** runs the git hooks: lint on pre-commit, tests on pre-push, Conventional Commits on commit-msg. It is one binary with YAML config; hk is younger and mostly pays off with mise tasks.

## Consequences

- Setup is `mise install && uv sync && uv run lefthook install`.
- pymarkdownlnt replaces the Node-based markdownlint, so Node is not needed.

## Alternatives considered

- **apt-installed tools:** versions differ per Ubuntu release, and apt has no lefthook or nfpm.
- **pre-commit:** another Python tool with its own environments; lefthook simply calls `just`.
- **Make:** just is simpler for a recipe list and has no tab pitfalls.
