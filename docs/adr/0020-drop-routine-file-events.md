# 0020: Drop routine file events in `analyze`

- Status: accepted
- Date: 2026-12-28

## Context

Two harmless reads raise alerts on every Ubuntu desktop. Installing packages runs debconf's Perl scripts, whose user lookup reads `/etc/shadow` (a `critical` alert). `pkexec` reads `/etc/pam.d/`, which Falco's own rule reports. The process behind debconf is `/usr/bin/perl`, and trusting all of Perl would hide any other script.

## Decision

`files.is_routine` drops exactly these events before the analyzers see them: `/usr/bin/perl` whose first argument is one of debconf's scripts, reading `/etc/shadow`; and `pkexec` reading `/etc/pam.d/`. The list is fixed in the code and documented in `docs/files.md`.

## Consequences

- It works the same for Falco and Tetragon, and can't break the engines' rule files.
- The raw events stay in the journal.
- A process can fake its command line. Reading `/etc/shadow` needs root, which could switch off monitoring anyway.

## Alternatives considered

- **Trust `/usr/bin/perl` for `shadow`:** hides every Perl script.
- **Match the script in the engine's rules:** Falco can, Tetragon's selectors can't.
- **Append to Falco's `user_known_read_sensitive_files_activities` macro:** Falco refuses to start if its rules no longer define that macro.
