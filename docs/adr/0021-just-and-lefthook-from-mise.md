# 0021: Install just and lefthook with mise

- Status: accepted
- Date: 2026-12-29

## Context

ADR 0007 installed every tool that is on PyPI with uv, including just and lefthook. Recipes therefore had to be started with `uv run just …`, or `mise exec -- uv run just …` when they needed nfpm. A task runner should not need a prefix you have to remember.

## Decision

- mise pins the tools you call directly, just and lefthook, next to uv and nfpm. The linters and test tools stay in uv.
- The justfile sets its shell to `uv run bash …`, so recipes find those tools and the venv stays in sync.
- The git hooks call `mise exec -- just …`, because an IDE may run them without mise activated.

## Consequences

- `just <recipe>` is the only form to remember. It needs mise activated in the shell.
- CI selects the Python version with `UV_PYTHON`, which overrides `.python-version` inside recipes.

## Alternatives considered

- **mise's `_.python.venv`:** also puts the tools on the PATH, but doesn't sync the venv, and only works where mise is activated.
