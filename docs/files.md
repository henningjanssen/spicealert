# Sensitive files

spicealert doesn't watch files itself. A file-access engine does that, [Falco](https://falco.org) or [Tetragon](https://tetragon.io) (`files.engine`; `auto` uses whichever is installed, Falco first). spicealert turns `[files]` into the engine's rules and reads its alerts from the journal.

## How it fits together

### Falco

```mermaid
flowchart LR
  C[[files] config + presets] --> A[spicealert apply]
  A --> R[/etc/falco/rules.d/spicealert.yaml/]
  A --> K[/etc/falco/config.d/spicealert.yaml/]
  R & K --> F[falco]
  F -- JSON alerts via syslog --> J[(journald)]
  J -- analyze, every minute --> P[file-access analyzer]
  P --> N[journal + notifications]
```

`config.d/spicealert.yaml` turns on `json_output` and `syslog_output`, so alerts reach journald as `SYSLOG_IDENTIFIER=falco`. It also sets `rule_matching: all`, because Falco otherwise stops at the first matching rule and its own rules would hide spicealert's; one read can therefore raise more than one alert. Falco reloads both files by itself. Falco's own default rules stay active, and their alerts are reported the same way.

### Tetragon

```mermaid
flowchart LR
  C[[files] config + presets] --> A[spicealert apply]
  A --> P[/etc/tetragon/tetragon.tp.d/spicealert-*.yaml/]
  A --> L[/etc/tetragon/tetragon.conf.d/export-allowlist/]
  P & L --> T[tetragon, restarted on change]
  T --> G[/var/log/tetragon/tetragon.log/]
  G -- tail -F --> S[spicealert-tetragon-events.service]
  S --> J[(journald)]
```

- The policies hook `security_file_open`, so Tetragon reports opens (for reading or writing) of watched files, filtered in the kernel.
- `export-allowlist` limits Tetragon's export to these kprobe events; without it every process start is logged too.
- Tetragon loads policies only at start, so `apply` restarts it when a policy changed.
- `spicealert-tetragon-events.service` copies the export file into journald (`SYSLOG_IDENTIFIER=tetragon-events`), so `analyze` and the optional log stack read one place.
- Tetragon selectors are limited (5 per hook, 8 files each), so a rule may become several policies (`spicealert-ssh-keys`, `spicealert-ssh-keys-2`).
- A selector takes one program condition. When a rule's trusted readers mix exact paths and prefixes (`/snap/firefox/`), all of them match as prefixes there: `/usr/bin/ssh` then also covers `/usr/bin/sshfs`. The defaults limit the mix to `browser-secrets` (browsers) and `.docker/config.json` (the Helm snap).

## Presets

| Kind | Shipped in | Yours in | Format |
|---|---|---|---|
| watch (files) | `/usr/share/spicealert/presets/watch/` | `/etc/spicealert/presets/watch/` | `description`, `severity` (info, warning, critical), `paths`, `home` |
| readers (programs) | `/usr/share/spicealert/presets/readers/` | `/etc/spicealert/presets/readers/` | `description`, `programs` |

A file in `/etc` overrides a shipped preset with the same name.

```toml
# /etc/spicealert/presets/watch/vault.toml
description = "Vault tokens"
severity = "critical"
paths = ["/etc/vault.d/"]        # absolute; a trailing / means everything below
home = [".vault-token"]          # relative to every home directory
```

Paths are deliberately simple, because both engines must be able to express them:

- `paths`: an exact absolute path, or a directory ending in `/`.
- `home` files match in every home, also for users added later (as the suffix `/.vault-token`).
- `home` directories ending in `/` are expanded per existing home when you run `apply`. After adding a user, run `sudo spicealert apply`.
- No globs, no `..`. Allowed characters: letters, digits, `._@+-` and spaces.
- Programs are exact absolute paths of the executable (symlinks resolved, e.g. `/usr/lib/cargo/bin/sudo`), or a prefix ending in `/` (`/snap/firefox/`).

## Trusting and narrowing

`files.exclude` lists trusted readers: their reads are never reported.

```toml
[files]
exclude = [
  "openssh",                                                   # a readers preset
  "/usr/bin/restic",                                           # a program, everywhere
  { program = "/usr/bin/rsync", watch = ["ssh-keys"] },        # only for one preset
  { program = "/usr/bin/rsync", home = [".ssh/id_ed25519"] },  # only for one file of a preset
]
```

A narrowed file must be spelled exactly like it is in the watch preset.

The defaults trust the Helm snap (`helm-snap`) for `.docker/config.json`. To opt out, run `sudo spicealert files unexclude helm-snap` or add `"!helm-snap"` to `files.exclude`. With Tetragon this also restores exact program matching for that file.

Tools installed in your home directory, for example by mise, are not trusted by default. If you add one, anything that can write to that directory is trusted for the file too:

```sh
sudo spicealert files exclude ~/.local/share/mise/installs/helm/ --path '~/.docker/config.json'
```

You can't trust a single script: `program` is the executable, so trusting `/usr/bin/python3.14` trusts every Python script. Narrow such an entry to the file it needs.

## Blocking

```toml
[files]
block = [
  { name = "browsers", watch = ["browser-secrets"], except = ["firefox", "chromium"] },
  { name = "curl-keys", program = "/usr/bin/curl", watch = ["ssh-keys", "cloud-credentials"] },
]
```

- Blocking needs Tetragon and a kernel with `CONFIG_BPF_KPROBE_OVERRIDE` (Ubuntu's has it; `spicealert doctor` checks). The program gets "permission denied" (EPERM), and the denial is reported as `critical`.
- With `program`, only that program is blocked. Without it, every program is blocked except those in `except` and the trusted readers in `files.exclude`.
- Every block is reported as `critical`.
- **Falco cannot block.** With Falco, block entries only raise critical alerts, and `validate` says so. The same happens on a kernel without override support (`apply` warns).
- `validate` refuses a block on the `shadow` files that would also block the `login` readers, because that locks everyone out.

## Commands

```sh
spicealert files exclude /usr/bin/rsync --path '~/.ssh/id_ed25519'
spicealert files unexclude /usr/bin/rsync          # removes all its entries
spicealert files block curl-keys --program /usr/bin/curl --watch ssh-keys
spicealert files unblock curl-keys
```

They write `/etc/spicealert/conf.d/50-local.toml` and run `apply`. A change that would make the config invalid is rolled back.

## Events for analyzers

See [plugins.md](plugins.md#analyzers). File events have `"kind": "file"`.

## Never reported

`analyze` drops a few accesses that are normal on Ubuntu and that the engines can't exclude ([ADR 0020](adr/0020-drop-routine-file-events.md)). The raw events stay in `journalctl -t falco` or `-t tetragon-events`, and hits of your own `files.block` entries are always reported.

- `/etc/shadow`, read by debconf's Perl scripts (`dpkg-preconfigure`, `dpkg-reconfigure`, `/usr/share/debconf/frontend`) while packages are installed, and by `adduser` when a package's install script starts it. Any other Perl script is still reported, and so is `adduser` started by anything else.
- `/etc/shadow`, read by `systemd-sysusers` when a package creates its system users, or by GDM when you log in. Only Falco's own rule is dropped; the `login` preset covers spicealert's.
- `/etc/shadow`, read by `grep ^root:` when dracut builds an initramfs, for example after a kernel update. Any other `grep` is still reported.
- `/etc/shadow`, `/etc/sudoers` and `/etc/pam.conf`, read by snapd's `snap-update-ns` when a snap that adds files to `/etc` starts. Only Falco's own rule is dropped; the default `files.exclude` covers spicealert's `shadow` watch.
- Files in a snap's data folder, read by `cp -av` when snapd copies them for the new revision during a refresh.
- `/etc/pam.d/`, read by `pkexec` or by GDM when you log in or unlock. Only Falco's own rules report this.
- `/etc/shadow`, `/etc/pam.conf` and `/etc/pam.d/`, read by `cat` or `grep` for a [Lynis](https://cisofy.com/lynis/) audit, and Lynis clearing its own `/var/log/lynis.log` and `/var/log/lynis-report.dat`. Falco's own rules name the parent process without its path, so there any parent called `lynis` counts; the `shadow` watch preset checks the path.

## What the journal keeps

Alerts hide code passed on the command line (`(inline code)`), but the engines' raw events hold the full command lines of the reading program and its parents. A password given as an argument can end up there. Members of the `adm` and `systemd-journal` groups can read them, and the optional log stack stores them too.

## Not covered

- Reads with the same origin as an earlier one that day: two different `sh -c` commands started by the same program look alike in an alert, and only the first is reported. The raw events have both.
- Reads through file descriptors opened before the engine started.
- Programs inside containers are reported with their path inside the container.
- Writes and deletions with Falco: only reads are watched. Tetragon reports every open, also for writing; renames and deletions are not watched.
