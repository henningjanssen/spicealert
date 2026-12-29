# 0019: Link secret reads to connections by pid

- Status: accepted
- Date: 2026-12-28

## Context

A stolen credential is only dangerous once it leaves the machine. A read of `~/.aws/credentials` and a new connection were two unrelated events, and for programs like `python3` or `node` neither says much on its own.

## Decision

The analyzer `secret-then-connect` reports a `critical` finding when the process that read a watched file opens a connection within five minutes. It matches by pid only, so a reader that replaces itself with another program (`exec`) is still found. It is opt-in.

## Consequences

- Programs that use their own credentials (`gh`, `npm`, `aws`) match too. Trust them for that file with `spicealert files exclude <program> --path <file>`.
- A secret passed to another process (`cat key | curl ...`) is not linked; OpenSnitch's events have no parent pid. The read itself is still reported by `file-access`.
- A connection that was already open more than a few seconds before the read is not linked.
- It reports after the fact and blocks nothing.
- Files that go to the same destination in one run share a finding, so a program that reads hundreds of files and contacts hundreds of hosts gives one finding per host, not one per pair. Every pair is still remembered: a file that wasn't reported for that host yet is reported later the same day.

## Alternatives considered

- **Match the parent process as well:** needs a parent pid in both kinds of events, and OpenSnitch doesn't log one.
- **Tetragon's `exec_id`:** immune to pid reuse, but Falco and OpenSnitch don't have it. Reuse within five minutes is unlikely.
- **On by default:** too many findings for developers until their tools are trusted.
