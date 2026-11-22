# Container exclusions

## Problem

Exclusions match program paths. A noisy but trusted container can't be silenced by name, and a path exclusion meant for the host (`/usr/bin/curl`) also matches the same path inside containers.

## Sketch

`exclude = [{ container = "web-1", hosts = [...] }]`. A small watcher (`docker events` / `podman events`) regenerates `spicealert-c-<name>-*` rules with `source.ip` set to the container's current IPs whenever containers start or stop.

## Cost

A long-running watcher, races while a container is starting, and a rule churn the daemon has to reload.

## Open questions

- Use Docker's static IP assignment (`--ip`) instead of a watcher?
- How should exclusions for compose projects or images (`image = "nginx:*"`) work?
