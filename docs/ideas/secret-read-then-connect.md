# Secret read, then a new connection

## Problem

A stolen credential is only dangerous once it leaves the machine. Today a read of `~/.aws/credentials` and a new outgoing connection are two unrelated findings.

## Sketch

An analyzer that sees both kinds of events in one run (they already arrive together on stdin): when a process reads a watched file and the same `pid` (or its parent) opens a new connection within a few minutes, report one `critical` finding naming the file and the destination. Keep a small state file for reads near the end of a run.

## Cost

One analyzer, about 50 lines. File events carry `pid`; OpenSnitch events carry `pid` too, so no engine change is needed.

## Open questions

- PIDs are reused; is `pid` + process path + a short window good enough, or do we need Tetragon's `exec_id`?
- Should trusted readers (ssh, git with a credential helper) be ignored here as well?
