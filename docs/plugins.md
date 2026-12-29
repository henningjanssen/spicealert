# Plugins

Plugins are plain executables in any language. No API, no imports.

| Kind | Shipped in | Yours in | Enabled by |
|------|-----------|----------|-----------|
| source | `/usr/share/spicealert/plugins/sources/` | `/etc/spicealert/sources.d/` | `sources = [...]` |
| analyzer | `/usr/share/spicealert/plugins/analyzers/` | `/etc/spicealert/analyzers.d/` | `analyzers = [...]` |

A plugin's name is its file name up to the first dot (`rare-port.py` → `rare-port`). A file in `/etc` overrides a shipped plugin with the same name.

## Contract (both kinds)

- Runs as the unprivileged system user `spicealert`, with `PATH`, `LANG` and `SPICEALERT_STATE_DIR` set and nothing else.
- `SPICEALERT_STATE_DIR` is a private, writable directory for this plugin. It persists between runs and is also the working directory.
- Timeout is 60 seconds.
- A non-zero exit code counts as a failure. spicealert logs it to the journal (`journalctl -t spicealert`) and carries on.
- stderr goes into the failure message. Use it for diagnostics.

## Sources

Print blocklist entries to stdout. spicealert cleans the output:

- it accepts plain domains, hosts-file lines (`0.0.0.0 x`, `127.0.0.1 x`), wildcard domains (`*.x`, stored as `x`), IPs and CIDRs
- it drops comments starting with `#` or `;`, `localhost` entries, private and reserved IP ranges, and junk

The result goes to `/var/lib/spicealert/lists/{domains,ips,nets}/<name>.txt`, and OpenSnitch reloads those files on its own. If a source fails or yields nothing, its previous list stays in place. Sources run daily (`spicealert-update.timer`) or on `sudo spicealert update`.

```sh
#!/bin/sh
# /etc/spicealert/sources.d/my-company.sh
set -eu
exec curl -fsSL https://intranet.example/blocklist.txt
```

Note that OpenSnitch matches domain lists exactly: listing `evil.com` does not block `www.evil.com`.

## Analyzers

On stdin you get the events logged since the last run, one JSON object per line. `kind` says which monitor it came from; skip kinds you don't handle.

Network connections (`"kind": "net"`):

```json
{"kind": "net", "time": 1700000000, "uid": 1000, "pid": 4242,
 "process": "/usr/bin/curl", "program": "/usr/bin/curl", "container": "",
 "args": "curl -s https://example.org", "cwd": "/home/me",
 "src_ip": "192.168.1.5", "src_port": 51234, "dst_ip": "93.184.215.14",
 "dst_host": "example.org", "dst_port": 443, "protocol": "tcp",
 "action": "allow", "rule": "spicealert-allow-curl"}
```

- `program` is `process` plus the script when that is an interpreter (Python, Node, Perl, Ruby, PHP, shells): `/usr/bin/python3.14 /home/me/tool.py`, `… -m http.server`, or `… (inline code)`, and `unknown program` when `process` is empty. Use it in messages; it comes from the command line, which a process can fake.
- `action` is `allow`, `deny` or `reject`. `rule` is the matching rule's name, or empty when the default action applied.
- `dst_host` is empty when OpenSnitch saw no DNS answer for the IP.
- `container` is `docker:<name>` or `podman:<name>` when the connection came from a running container (matched by `src_ip`), and empty otherwise. For forwarded traffic OpenSnitch may not know the process, so `process` can be empty or a placeholder; use `container` and `src_ip` instead.

File access (`"kind": "file"`, see [files.md](files.md)):

```json
{"kind": "file", "time": 1700000000, "engine": "falco", "uid": 1000, "pid": 4242,
 "process": "/usr/bin/cat", "program": "/usr/bin/cat",
 "args": "cat /home/me/.ssh/id_ed25519", "cwd": "/home/me",
 "parents": ["/usr/bin/bash", "/snap/code/285/usr/share/code/code"],
 "path": "/home/me/.ssh/id_ed25519", "access": "read", "rule": "spicealert-ssh-keys",
 "severity": "warning", "output": "..."}
```

- `rule` is `spicealert-<watch preset>` or `spicealert-block-<name>` for spicealert's rules, or the name of one of the engine's own rules. `path` can be empty for engine rules that aren't about a file.
- `parents` names the processes that started this one, the direct parent first, in the form of `program`. Falco gives up to four; Tetragon gives the direct parent, and more if it exports ancestors. Empty for the engines' own rules. Connections have no `parents`, because OpenSnitch doesn't log them.
- `parent_name` (Falco only) is the direct parent's process name in alerts from Falco's own rules, and empty otherwise. Any program can choose its name.
- `access` is `read` (Falco), `open` (Tetragon: opened for reading or writing), or `denied` when a block stopped it.
- `severity` comes from the watch preset (or the engine's priority); `uid` and `pid` are -1 when unknown.

On stdout, print one finding per line as `severity<TAB>message`, where severity is `info`, `warning` or `critical`. Other lines are ignored. Findings go to the journal, and the first five per run also go to desktop notifications for `notify_users`.

Analyzers run every minute (`spicealert-analyze.timer`). They see connections after the fact and cannot block anything; blocking is done by rules and blocklists.

Shipped analyzers:

| Name | Reports |
|------|---------|
| `blocklist-hits` (on by default) | connections denied by a blocklist |
| `file-access` (on by default) | watched files read by untrusted programs, once per program, file, origin (parent processes) and day |
| `secret-then-connect` | a process that read a watched file and then opened a connection, once per program, file, destination, origin and day; files for the same destination share one finding, which names the first and counts the rest |
| `rare-port` | allowed connections to uncommon ports, once per program and port; not loopback or multicast |
| `new-country` | a program contacting a country it hasn't contacted before (needs `geoip-bin`) |

Minimal example:

```python
#!/usr/bin/python3 -I
# /etc/spicealert/analyzers.d/no-telnet.py
import json, sys

for line in sys.stdin:
    e = json.loads(line)
    if e["kind"] == "net" and e["dst_port"] == 23 and e["action"] == "allow":
        print(f"critical\t{e['process']} opened telnet to {e['dst_host'] or e['dst_ip']}")
```

Then add `analyzers = ["no-telnet"]` to a drop-in, run `spicealert validate`, and wait a minute.

## Extra subcommands

Any executable called `spicealert-<name>` on `PATH` runs as `spicealert <name> [args]`, and shell completion lists it.
