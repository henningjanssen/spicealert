# spicealert

Know when something on your Ubuntu, Fedora or Arch machine talks to places it shouldn't, or reads files it shouldn't.

spicealert has two monitors with one config, one set of plugins and one place for alerts:

- **Network:** [OpenSnitch](https://github.com/evilsocket/opensnitch), a per-program application firewall with a desktop UI.
- **Sensitive files:** [Falco](https://falco.org) or [Tetragon](https://tetragon.io), your choice. They watch who reads SSH keys, password hashes, cloud credentials, GPG keys, browser profiles and keyrings; Tetragon can also block. See [Sensitive files](#sensitive-files).

On top of OpenSnitch it adds:

- **Popups for new connections.** Every new program and destination pair asks once. If you don't answer, the connection is allowed.
- **Exclusions.** Programs you trust, such as Firefox, never cause popups. Their traffic is still logged and visible.
- **Blocklists.** Known malware, phishing and botnet destinations are always denied, and you get a notification.
- **Analyzers.** Small plugins look at recent connections and alert on anything odd, for example uncommon ports or new countries.
- **A UI to inspect traffic.** OpenSnitch's window shows connections by host, program, IP, port and user.

Works on Ubuntu 26.04+ desktops, on WSL2 (Windows 11, via WSLg) on Fedora 45 and on Arch Linux.

## What is monitored

Every **new outgoing connection from a program on this machine**, whatever the protocol: TCP, UDP (including DNS and QUIC/HTTP3), UDP-Lite and SCTP, over IPv4 and IPv6. OpenSnitch hooks netfilter's output path. It works out which program opened each connection, and reads DNS answers to show host names instead of bare IPs.

**Containers and VMs** are covered as well. Docker (`docker0`, `br-*`), Podman, libvirt VMs (`virbr*`) and LXD bridges are intercepted on the host's forward path. Their connections get popups, blocklists and logging like local programs, and alerts name the container (`/usr/bin/curl in docker:web-1`). Containers with `--network host` and rootless Podman/Docker go through the host's normal output path anyway; rootless traffic shows up as `slirp4netns` or `pasta`.

Not covered:

- **Incoming connections.** That job belongs to a classic firewall (`ufw`).
- **ICMP ping and unreachable messages.** OpenSnitch's default system rules allow these.
- **Traffic between containers on the same bridge.** It never leaves the bridge.
- **Windows programs on WSL.**

## Sensitive files

spicealert writes rules for the files you watch and reports every read by a program you don't trust. Install one engine first (neither is in the distributions' repositories), then check it:

```sh
sudo spicealert install falco      # Falco's signed apt or rpm repo, modern eBPF probe (not on Arch)
sudo spicealert install tetragon   # or: pinned Tetragon release (sha256-checked); can also block
spicealert doctor
```

| | Falco | Tetragon |
|---|---|---|
| Alerts on reads of watched files | yes | yes (on every open) |
| Blocks (`files.block`) | no, alerts instead | yes, the program gets "permission denied" |
| Its own extra detections | yes, Falco's default rules | no |
| Upgrades | `apt-get upgrade` or `dnf upgrade` | `sudo spicealert install tetragon` again |

| Watched by default | Files |
|---|---|
| `ssh-keys` | `~/.ssh/id_*` of every user, SSH host keys |
| `shadow` | `/etc/shadow`, `/etc/gshadow` |
| `cloud-credentials` | `~/.aws/credentials`, gcloud, Azure, `~/.kube/config`, `~/.docker/config.json`, `.netrc`, `.git-credentials`, `gh`, npm, PyPI, Terraform |
| `gpg` | `~/.gnupg/private-keys-v1.d/` |
| `browser-secrets` | Firefox and Chromium/Chrome profiles (distribution packages and snap) |
| `keyrings` | GNOME Keyring, KWallet |

Trusted readers never cause alerts: `openssh`, `login` (sudo, login, passwd, sshd…), `gnupg`, `gnome-keyring`, `firefox`/`chromium` for their own profiles, Seahorse (GNOME's "Passwords and Keys") for SSH keys, snapd for the password files, `docker` (with its buildx plugin) and `gh` for their own login file, and the Helm snap (`helm-snap`) for Docker's. Opt out of the last with `sudo spicealert files unexclude helm-snap`. Each alert names the program (and the script, for Python, Node and the like), the user and the file, once per program, file and day. The same read started by something else, such as a script running `cat` after you did, is reported again. See [docs/files.md](docs/files.md) for presets, narrowing and blocking.

## Quick start

```sh
# download spicealert_<version>_all.deb from the releases page, then:
sudo apt-get install ./spicealert_*_all.deb
spicealert user-init          # as yourself, not root
```

On Fedora, OpenSnitch is not in the repositories. Download `opensnitch-<version>-1.x86_64.rpm` and `opensnitch-ui-<version>-1.noarch.rpm` from [OpenSnitch's releases](https://github.com/evilsocket/opensnitch/releases) (tested with 1.8.0) and install all three together:

```sh
sudo dnf install ./opensnitch-*.rpm ./spicealert-*.noarch.rpm
spicealert user-init          # as yourself, not root
```

On Arch, pacman gets OpenSnitch from the `extra` repository:

```sh
sudo pacman -U ./spicealert-*-any.pkg.tar.zst
spicealert user-init          # as yourself, not root
```

Then log out and in again (or start `opensnitch-ui`). The OpenSnitch icon in the tray opens the traffic viewer.

Check that everything is in place:

```sh
spicealert doctor
spicealert status
```

## Daily use

| I want to…                              | Command                                      |
|-----------------------------------------|----------------------------------------------|
| stop popups for a program, for everyone | `spicealert net exclude firefox` (preset) or `spicealert net exclude /opt/app/bin/app` |
| …only for my own user                   | `spicealert net exclude --user firefox`            |
| …only for some hosts and/or ports       | `spicealert net exclude thunderbird --port 993 --port 465` or `spicealert net exclude /usr/bin/curl --host api.github.com --host '*.githubusercontent.com'` |
| get popups for it again                 | `spicealert net unexclude firefox` (removes all its exclusions) |
| never be asked, only log                | `spicealert net mode passive`                      |
| deny when I don't answer a popup        | `spicealert net mode strict`                       |
| see the effective configuration         | `spicealert config`                            |
| check config files after editing        | `spicealert validate`                          |
| refresh blocklists now                  | `sudo spicealert update`                       |
| see past alerts                         | `journalctl -t spicealert`                     |
| pause my desktop notifications          | `spicealert snooze 2h` (or `30m`, `1d`), end early with `spicealert unsnooze` |
| trust a program to read watched files   | `spicealert files exclude /usr/bin/rsync` or narrowed: `spicealert files exclude /usr/bin/rsync --path '~/.ssh/id_ed25519'` |
| stop trusting it                        | `spicealert files unexclude /usr/bin/rsync`    |
| block a program from files              | `spicealert files block curl-keys --program /usr/bin/curl --watch ssh-keys` (Tetragon only; Falco alerts) |
| remove a block                          | `spicealert files unblock curl-keys`           |
| see raw file-access events              | `journalctl -t falco` or `journalctl -t tetragon-events` |
| turn on the log stack and dashboards    | `spicealert observe enable victorialogs grafana`, off again with `spicealert observe disable …` |
| see which presets exist                 | `spicealert __complete presets`                |

Shell completion works out of the box for bash, zsh and fish. For other setups use `eval "$(spicealert autocomplete zsh)"`.

## Configuration

Files are read in this order; later ones win:

1. `/usr/share/spicealert/defaults.toml`: shipped defaults. Don't edit this file.
2. `/etc/spicealert/spicealert.toml`: your main file.
3. `/etc/spicealert/conf.d/*.toml`: drop-ins, in name order. The `spicealert net`, `files`, `observe` and `install` commands write `50-local.toml`.
4. `~/.config/spicealert/spicealert.toml` and `~/.config/spicealert/conf.d/*.toml`: per user. Only `notify`, `snooze_until` (written by `spicealert snooze`), `net.popup_timeout` and `net.exclude` are allowed here. Your exclusions only apply to programs running as you.

Lists add up across files. `"!name"` removes an entry that an earlier file added, and an empty list (`exclude = []`) clears everything set before it.

A narrowed exclusion (a table) is silent only when **all** its conditions match: the program, one of the `hosts` (if given) and one of the `ports` (if given). Any other connection by that program still gets a popup. Host matching works like this:

- `example.com` matches exactly that host.
- `*.example.com` matches `example.com` and every subdomain of it.
- Hosts are only known when OpenSnitch saw the DNS answer. A connection to a bare IP doesn't match a `hosts` condition.

Settings are grouped into tables: `[net]` for network monitoring, `[files]` for sensitive files, shared settings at the top. `net.mode = "strict"` is the same as `mode = "strict"` under `[net]`.

```toml
analyzers = ["blocklist-hits", "rare-port"]
notify = "desktop"             # desktop | none
notify_users = ["@sudo", "@wheel"]  # users or @groups that get desktop notifications

[net]
mode = "popup"                 # popup | passive | strict
popup_timeout = 30             # seconds a popup waits
exclude = [
  "firefox",                   # a whole program: preset or absolute path
  { program = "thunderbird", ports = [993, 465] },
  { program = "/usr/bin/curl", hosts = ["api.github.com", "*.githubusercontent.com"] },
]
sources = ["hagezi-tif-mini", "feodo-ips", "spamhaus-drop"]
forward_interfaces = ["docker0", "br-*", "podman*", "cni-podman*", "virbr*", "lxdbr*"]
                               # bridges whose traffic is intercepted; [] = this host only

[files]
engine = "auto"                # auto | falco | tetragon | none
watch = ["ssh-keys", "shadow", "cloud-credentials", "gpg", "browser-secrets", "keyrings"]
exclude = [
  "openssh", "login", "gnupg", "gnome-keyring",
  { program = "firefox", watch = ["browser-secrets"] },         # browsers: own profiles only
  { program = "/usr/bin/rsync", home = [".ssh/id_ed25519"] },   # trusted for this file only
]
block = [{ name = "curl-keys", program = "/usr/bin/curl", watch = ["ssh-keys"] }]
```

After editing a file, run `spicealert validate`, then `sudo spicealert apply`.

## History and dashboards

Recent history is in the journal: `journalctl -t spicealert` (findings), `-t falco` or `-t tetragon-events` (file access), `-t opensnitch` (connections), and in the OpenSnitch UI.

For dashboards, turn on the optional log stack: VictoriaLogs, Grafana and Alertmanager as Podman containers on this machine, each one opt-in. They show top programs, destinations, files and parent processes, point out what is new or odd, and let you click through to everything one program did.

```sh
sudo apt-get install podman systemd-journal-remote nftables   # Fedora: dnf, same names; Arch: pacman -S podman nftables
spicealert observe enable victorialogs grafana            # + alerting for vmalert and Alertmanager
```

Then open `http://127.0.0.1:3000`. If that port is taken (dev containers often use it), add `--grafana-port 3001`. See [docs/observe.md](docs/observe.md).

## Silent mode and extra checks

`spicealert net mode passive` stops all popups: every connection is allowed and logged. Blocklisted destinations are still denied, and you still get spicealert's own notifications. An unknown destination that is on no blocklist then only shows up in the log, so consider turning on two more analyzers in `/etc/spicealert/conf.d/` (they add to the default ones):

```toml
analyzers = ["secret-then-connect", "rare-port"]
```

- `secret-then-connect` reports a program that reads a watched file and connects to another machine within five minutes.
- `rare-port` reports the first time a program uses an uncommon port.

Tools that use their own credentials, such as `npm` or `aws`, match `secret-then-connect` too. Trust them for that file: `spicealert files exclude <program> --path '~/.npmrc'`.

For Python, Node, Perl, Ruby, PHP and shells, alerts also name the script: `/usr/bin/python3.14 /home/me/tool.py`. The name comes from the command line, so a malicious program can fake it. File alerts also show what started the program, up to four levels with Falco: `/usr/bin/cat (uid 1000, pid 4242) read …, started by /usr/bin/dash <- /usr/bin/node /opt/npm-cli.js <- /usr/bin/bash`. Connection alerts can't, because OpenSnitch doesn't log parents. See [docs/plugins.md](docs/plugins.md) for all analyzers.

## Notifications

Findings always go to the journal (`journalctl -t spicealert`), and the first five per run go to desktop notifications for `notify_users`.

`spicealert snooze 2h` pauses the desktop notifications for your user, critical ones included. It ends by itself, also after a reboot. Monitoring, blocking, the journal, Apprise and OpenSnitch's own popups carry on, and missed notifications are not shown later.

To also get them on your phone, by email or in chat, install [Apprise](https://github.com/caronc/apprise) (`sudo apt-get install apprise`, `sudo dnf install apprise` or `sudo pacman -S apprise`) and list the services in `/etc/spicealert/apprise.yml`. Keep that file private, because it holds tokens:

```sh
sudo install -m 600 /dev/null /etc/spicealert/apprise.yml
sudoedit /etc/spicealert/apprise.yml
```

```yaml
urls:
  - ntfy://ntfy.sh/my-secret-topic
  - mailtos://user:app-password@gmail.com
```

`spicealert doctor` checks that Apprise is installed and that the file isn't readable by others.

## Performance and resource use

spicealert runs briefly from two timers and has no daemon of its own (with Tetragon, a 2 MB `tail` forwards its events to the journal); the engines cause nearly all of the cost. Plan for about 280 MB of memory for network monitoring with the UI open, plus 85 to 150 MB for a file engine.

| Running all the time | Memory | Idle CPU (of one core) |
|---|---|---|
| OpenSnitch daemon, default blocklists (about 132,000 entries) | 70 MB | 0.6% |
| OpenSnitch UI | 205 MB | not measured |
| Falco *or* | 85–100 MB | 0.4% |
| Tetragon | 95–150 MB | under 0.1% |
| Optional log stack: Grafana | 750 MB | 2% |
| Optional log stack: everything else | 270 MB | 0.5% |

The log stack also needs about 1.6 GB of disk for its container images.

| Timer job | CPU time | Peak memory |
|---|---|---|
| `analyze`, every minute, nothing new | 0.07 s | 13 MB |
| `analyze` with 1,000 / 10,000 new connections | 0.13 s / 0.6 s | 16 MB / 51 MB |
| …with `secret-then-connect` and `rare-port` turned on | 0.26 s / 1.0 s | 24 MB / 54 MB |
| `update`, daily, downloads about 2.4 MB | 0.65 s | 44 MB |

What each analyzer adds to a run, by number of new connections:

| Analyzer | None | 1,000 | 10,000 |
|---|---|---|---|
| `blocklist-hits` (on by default) | 0.02 s | 0.02 s | 0.05 s |
| `file-access` (on by default) | 0.02 s | 0.03 s | 0.05 s |
| `rare-port` | 0.02 s | 0.03 s | 0.07 s |
| `secret-then-connect` | 0.03 s | 0.03 s | 0.09 s |
| `new-country` | 0.03 s | 0.7 s | 7 s |

`new-country` starts `geoiplookup` once per connection. A process that reads many watched files is cheap too: `secret-then-connect` took 0.2 s and 67 MB for one with 1,000 reads and 1,000 connections. When nothing is new, `analyze` doesn't start any analyzer.

What programs notice:

| Operation | Without | With |
|---|---|---|
| Open a TCP connection | 0.01–0.02 ms | 0.1 ms |
| …from a process that just started | 0.05 ms | 0.2–0.25 ms |
| Throughput of an open connection | 68 Gbit/s | no measurable change |
| Open, read and close any file | 1.5 µs | 2.5 µs (Falco), 9 µs (Tetragon) |
| Start a small program | 0.38 ms | 0.42 ms (Falco), 0.51 ms (Tetragon) |
| `grep -r` over many small cached files | 0.20 s | 0.22 s (Falco), 0.40 s (Tetragon) |

- **Popups pause the program.** Its connection waits until you answer or `net.popup_timeout` (30 seconds) runs out. For unattended machines, use `spicealert net mode passive`.
- **Many short connections cost more.** After 15,000 connections in quick succession, each new one took about 0.8 ms until the closed sockets expired a minute later.
- **Every new connection is logged.** Expect about 1.3 KB in the journal for each, more with long command lines; journald's own size limit applies.
- **Falco uses more CPU on busy machines, Tetragon slows file opens more.** The file tests cost Falco 1.3 s of CPU time and Tetragon 0.3 s. Falco also dropped events at the peak (hundreds of thousands per second), so it can miss a read under extreme load.

Measured in December 2026 with spicealert 0.1.0, OpenSnitch 1.6.9, Falco 0.45.2 and Tetragon 1.8.0, in an Ubuntu 26.04 VM (4 vCPUs of an i9-14900HX, 3 GB RAM, kernel 7.0). Network tests ran between two network namespaces inside the VM, so they show the added cost without a real network's delay. Values are medians; memory is each process's proportional share. The UI ran without a display, so popup waits were not timed. Expect different numbers on your hardware; to repeat the tests, run `just bench` ([bench/](bench/)).

## Multiple users

OpenSnitch is one system-wide service, and only one UI receives popups at a time. On a shared machine that should be the admin's. Connections from other users fall back to the configured mode (allow in `popup` mode) and are still logged and analyzed.

Adding an exclusion is a privileged action: it creates a firewall rule. Even `exclude --user` therefore asks for `sudo`. See [ADR 0008](docs/adr/0008-multi-user-model.md).

## WSL2

- systemd must be on: put `[boot]` and `systemd=true` in `/etc/wsl.conf`, then run `wsl --shutdown`.
- The UI opens as a normal window through WSLg. `spicealert user-init` starts it from `~/.profile`.
- Only Linux programs inside WSL are monitored. Windows programs are not.
- `spicealert doctor` tells you if the WSL kernel is missing anything.

## Extending

Bring your own blocklist sources and analyzers as small executables in any language; see [docs/plugins.md](docs/plugins.md). A program called `spicealert-<name>` on your `PATH` becomes `spicealert <name>`.

## Uninstall

```sh
sudo apt-get remove spicealert   # keeps /etc/spicealert
sudo apt-get purge spicealert    # also removes spicealert's rules and state
```

On Fedora and Arch, `sudo dnf remove spicealert` and `sudo pacman -R spicealert` do what purge does: they remove the rules and state too. Files you edited in `/etc/spicealert` are kept as `*.rpmsave` or `*.pacsave`, and your own drop-ins stay.

Rules you made in the OpenSnitch UI are never touched. OpenSnitch itself stays installed. To remove it as well, run `sudo apt-get purge opensnitch python3-opensnitch-ui`.

Purging also removes spicealert's Falco and Tetragon files, but not the engines. To remove them:

- Falco: `sudo apt-get purge falco`, then `sudo rm /etc/apt/sources.list.d/falcosecurity.list /usr/share/keyrings/falco-archive-keyring.gpg`. On Fedora: `sudo dnf remove falco`, then `sudo rm /etc/yum.repos.d/falcosecurity.repo /usr/share/keyrings/falcosecurity-packages.asc`.
- Tetragon: run `uninstall.sh` from the same release tarball, as Tetragon's docs describe.

## Contributing

```sh
mise install          # uv, just, lefthook and nfpm (see mise.toml); needs mise activated in your shell
uv sync               # linters and test tools, exact versions from uv.lock
lefthook install
just check            # lint + tests; run before every commit
just package          # build the .deb, .rpm and Arch package into dist/
```

Commits follow [Conventional Commits](https://www.conventionalcommits.org/); the commit-msg hook enforces it. Read [AGENTS.md](AGENTS.md) for the repo map and rules, and [docs/](docs/) for architecture and decisions.
