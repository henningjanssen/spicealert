# 0015: Forward Tetragon events into journald with `tail -F`

- Status: accepted
- Date: 2026-11-22

## Context

OpenSnitch and Falco log through syslog, so `analyze` reads both from journald with one cursor, and the optional log stack ships journald as a whole. Tetragon only exports JSON lines to a rotating file (`/var/log/tetragon/tetragon.log`) or streams them over gRPC (`tetra getevents`, live only).

## Decision

- Ship `spicealert-tetragon-events.service`: `tail -n0 -F /var/log/tetragon/tetragon.log` with `SyslogIdentifier=tetragon-events`. `apply` enables it when Tetragon is the engine and disables it otherwise.
- Limit Tetragon's export to kprobe events (`tetragon.conf.d/export-allowlist`), so process starts don't flood the file and the journal.
- Hook `security_file_open` rather than `security_file_permission`, which fires on every `read()`.

## Consequences

- One reader, one cursor, one event pipeline for all engines. No offset or rotation code of our own.
- Events are stored twice (Tetragon's file and the journal). With the export limited to file events that is small.
- Events written while the unit is stopped are not forwarded (`-n0`).
- `export-allowlist` is a Tetragon-wide setting. Someone using Tetragon for other policies too must extend that file, and spicealert would overwrite it on `apply`.

## Alternatives considered

- **Read the export file in `analyze` with a saved offset:** needs rotation handling, and the log stack would not see the events.
- **`tetra getevents` as a long-running service:** the gRPC stream is fine, but it is one more Tetragon binary and protocol to track.
