# Web dashboard

## Problem

The OpenSnitch UI is a desktop app. Headless servers, or viewing from another device, would benefit from a browser view.

## Sketch

A read-only page served locally by a `spicealert-web` extension subcommand. It reads the same journal events the analyzers get, plus spicealert findings, and groups them by program, host and port.

## Cost

A long-running service, authentication, and HTML/JS to maintain. That works against "prefer existing tools".

## Open questions

- Could the existing remote-UI feature (the daemon reporting to a UI on another host) cover the need instead?
- Would existing tools fit, for example shipping the CSV via OpenSnitch's `remote_syslog` logger to a log stack?
