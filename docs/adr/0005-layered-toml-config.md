# 0005: Layered TOML config that generates OpenSnitch files

- Status: accepted
- Date: 2026-11-22

## Context

OpenSnitch keeps one JSON file per rule, but `default-config.json` and the UI's `settings.conf` are single files with no conf.d support. We wanted a conf.d pattern, per-user settings, validation with line numbers, and a config that root can read safely.

## Decision

- Layers: `defaults.toml` → `/etc/spicealert/spicealert.toml` → `/etc/spicealert/conf.d/*.toml` → the user's XDG dir (whitelisted keys only). Scalars override; lists accumulate, and `"!x"` removes `x`.
- `spicealert apply` generates `spicealert-*` rule files and patches only the keys it owns in OpenSnitch's files. It never touches anything else.
- The format is TOML, read with the stdlib `tomllib`.
- Keys are grouped by monitor into tables (`[net]`, `[files]`), with shared keys (`notify`, `analyzers`) at the top level. Internally they are dotted (`net.mode`). That way one file covers the whole stack and `exclude` can mean different things per monitor.

## Consequences

- Admins, config management and `spicealert net exclude` (which writes `conf.d/50-local.toml`) can each own a file without conflicts.
- Rules created in the OpenSnitch UI keep working next to ours.
- `tomllib` can't write TOML, so a 15-line writer handles our own flat drop-in. A round-trip test covers it.

## Alternatives considered

- **YAML:** needs `python3-yaml`; implicit typing (`no` → false, the "Norway problem", octal numbers) and indentation errors are risky in a firewall config that root reads.
- **Bash `KEY=value` files that get sourced:** sourcing a user's file as root means root executes the user's code.
- **Editing OpenSnitch files directly:** no layering, no validation, and conflicts with the UI.
