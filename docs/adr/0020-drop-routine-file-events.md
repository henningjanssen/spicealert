# 0020: Drop routine file events in `analyze`

- Status: accepted
- Date: 2026-12-28

## Context

Two harmless reads raise alerts on every Ubuntu desktop. Installing packages runs debconf's Perl scripts, whose user lookup reads `/etc/shadow` (a `critical` alert). `pkexec` reads `/etc/pam.d/`, which Falco's own rule reports. The process behind debconf is `/usr/bin/perl`, and trusting all of Perl would hide any other script.

## Decision

`files.is_routine` drops exactly these events before the analyzers see them: `/usr/bin/perl` whose first argument is one of debconf's scripts, reading `/etc/shadow`; and `pkexec` reading `/etc/pam.d/`. The list is fixed in the code and documented in `docs/files.md`.

## Consequences

- It works the same for Falco and Tetragon, and can't break the engines' rule files.
- The raw events stay in the journal.
- A process can fake its command line. Reading `/etc/shadow` needs root, which could switch off monitoring anyway.

## Alternatives considered

- **Trust `/usr/bin/perl` for `shadow`:** hides every Perl script.
- **Match the script in the engine's rules:** Falco can, Tetragon's selectors can't.
- **Append to Falco's `user_known_read_sensitive_files_activities` macro:** Falco refuses to start if its rules no longer define that macro.

## Update 2026-12-29

The list now also has GDM reading `/etc/pam.d/`, `adduser` reading `/etc/shadow` when a dpkg maintainer script started it, and Lynis: `cat` and `grep` reading the password and PAM files for it, and clearing its own two logs. `systemd-sysusers` reading `/etc/shadow` is dropped for Falco's own rule only, because `files.exclude` (the `login` preset) already decides about spicealert's. Trusting `perl`, `cat` or `grep` in `files.exclude` would hide far more.

Falco's own rules give only the parent's process name, which a program can choose. A root process with a parent called `lynis` can therefore hide these reads from Falco's own rule, but `spicealert-shadow` still reports `/etc/shadow` unless the parent is `/usr/sbin/lynis`.

## Update 2027-01-01

The list now also has dracut, Ubuntu's initramfs builder, copying root's entry from `/etc/shadow` with exactly `grep ^root: /etc/shadow`. As with Lynis, Falco's own rule goes by the parent's name, and `spicealert-shadow` checks that the parent is `/usr/bin/dracut`.

It also has GDM reading `/etc/shadow` at login and `snap-update-ns` reading `/etc/shadow`, `/etc/sudoers` and `/etc/pam.conf`, both for Falco's own rule only, because `files.exclude` decides about spicealert's. snapd copying a snap's data with `cp -av` during a refresh is dropped when the parent is snapd and the file is in the copied folder.

The `login` preset now trusts `systemd-executor`, which opens the PAM session for `user@.service` before it becomes the user's systemd. A system service could make it read `/etc/shadow` (`LoadCredential=`), but installing one needs root.
