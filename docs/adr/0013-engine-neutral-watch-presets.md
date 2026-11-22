# 0013: Engine-neutral watch and readers presets

- Status: accepted
- Date: 2026-11-22

## Context

Users must say which files are sensitive and which programs may read them, without knowing Falco's condition language or Tetragon's selectors. Both engines must be able to express whatever they write.

## Decision

- **Watch presets** (`presets/watch/*.toml`) list files: `paths` are exact absolute paths or directories ending in `/`; `home` entries are relative to every home directory.
- **Readers presets** (`presets/readers/*.toml`) list trusted programs: exact executable paths or prefixes ending in `/`.
- `files.watch`, `files.exclude` (trusted readers, optionally narrowed to presets or single files) and `files.block` refer to them by name.
- `watch.rules()` turns the config into `Rule`s of exact/prefix/suffix file matches and exact/prefix program matches. Those operators exist in both engines.
- A home *file* becomes a suffix match (`/.ssh/id_rsa`), which covers users created later. A home *directory* is expanded per existing home at `apply`, because neither engine has "contains".
- `validate` refuses a block that covers the `shadow` files without sparing the `login` readers.

## Consequences

- Presets are data, so adding one needs no code, and tests check every shipped preset.
- Suffix matches also catch the same name outside a home (e.g. `/tmp/x/.ssh/id_rsa`). That's acceptable for alerts.
- After adding a user, `apply` must run again for home-directory entries.
- Program paths must be the resolved executable (`/usr/lib/cargo/bin/sudo` on Ubuntu 26.04), which presets must track per Ubuntu release.

## Alternatives considered

- **Globs:** Tetragon cannot match them.
- **Engine-specific rule snippets in the config:** most expressive, but users would need to learn both languages and could not switch engines.
