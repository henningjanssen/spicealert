# Real-time plugins

## Problem

Analyzers run after the fact, so they can alert but can't block or auto-answer a connection.

## Sketch

A small gRPC proxy sits between opensnitchd and the Qt UI. It implements OpenSnitch's UI service (`ui.proto`) towards the daemon and forwards to the real UI. For each `AskRule`, it first asks "decider" plugins (stdin: connection JSON, stdout: `allow|deny|ask`, with a short timeout) and only falls back to the popup on `ask`. It could also forward popups to several users' UIs.

## Cost

- We would have to track `ui.proto` across OpenSnitch releases.
- Every new connection gets the plugin's latency.
- A crash in the proxy means no popups, so it needs a fail-open path.

## Open questions

- How do we keep a slow plugin from stalling connections? It would need a hard timeout with a default answer.
- How does the daemon's notification channel (rule changes from the UI) pass through the proxy?
