# 0012: Falco and Tetragon as pluggable file-access engines

- Status: accepted
- Date: 2026-11-22

## Context

spicealert should also tell who reads sensitive files (SSH keys, password hashes, credentials), the way Tetragon does. As with OpenSnitch, an existing engine should do the watching. The candidates were auditd, Tetragon and Falco.

| | auditd | Tetragon | Falco |
|---|---|---|---|
| Hook | kernel audit subsystem | eBPF on LSM/kprobes, filtered in the kernel | eBPF syscall capture, rules in user space |
| Can block | no | yes (override return value, kill) | no |
| Ready-made sensitive-file rules | no | few examples | yes ("Read sensitive file untrusted", …) |
| Wildcards for every user's `~/.ssh` | no | prefix/postfix | glob, prefix, suffix |
| Install | Ubuntu archive | GitHub tarball, no apt repo | Falco's signed apt repo |
| Overhead | low for watches | lowest | moderate |

## Decision

- Support **Falco and Tetragon**, chosen by `files.engine` (`auto` picks whichever is installed, Falco first). Only one is active at a time.
- The config does not name engine features. It names files and programs in a model both engines can express ([ADR 0013](0013-engine-neutral-watch-presets.md)); `falco.py` and `tetragon.py` translate it.
- Each engine reports into journald, so `analyze` reads one source with one cursor and analyzers get one event format (`"kind": "file"`).
- Generated YAML is written as JSON, which is valid YAML, so the runtime keeps using the standard library only.
- auditd is not supported: no wildcards across users, ugly multi-record logs, and it would need every rule written by us.

## Consequences

- Falco gives the most for the least code: its default rules stay active and are reported too. Tetragon adds blocking.
- Neither engine is in the Ubuntu archive. `spicealert install` fetches them ([ADR 0014](0014-install-subcommand.md)).
- The common model is the weakest of both: no globs or "contains" (Tetragon lacks them).
- Two engines means two translators and two parsers to keep in step with upstream. CI runs a real smoke test for each.

## Alternatives considered

- **Only Falco:** less code, but no way to block.
- **Only Tetragon:** blocking, but no ready-made rules, no apt upgrades, and Kubernetes-first documentation.
- **auditd:** see above.
