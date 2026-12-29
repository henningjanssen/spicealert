# 0008: Multi-user model

- Status: accepted
- Date: 2026-11-22

## Context

OpenSnitch runs one system daemon with system-wide rules, and the daemon talks to a single UI address. Rules can match `user.id`.

## Decision

- **System config** is owned by root. **User config** in `~/.config/spicealert` may set only `notify`, `snooze_until`, `net.popup_timeout` and `net.exclude`.
- A user's exclusions become rules that match **process path AND that user's uid** (`spicealert-u<uid>-*`), so they never affect other users.
- Turning a user's config into rules needs root (`sudo spicealert apply --for-user UID`, which `spicealert net exclude --user` calls). An allow rule is a privileged change, so on a shared machine non-admins cannot exempt their own programs. This is intended.
- When root reads a user's files, it skips symlinks and files that user doesn't own.
- Analyzer input comes from the daemon (syslog → journald), not from any user's UI database. It works with no UI running and covers all users.
- Desktop notifications go to `notify_users` (users or `@group`, default `@sudo` and Fedora's `@wheel`) with an active session bus, unless a user opted out (`notify = "none"`) or snoozed them (`snooze_until`).

## Consequences

- One user's UI (normally the admin's) gets the popups. Other users' unanswered connections follow the mode's default and are still logged and analyzed.
- Notifications use `setpriv` + `notify-send` on `/run/user/<uid>/bus`.

## Alternatives considered

- **Read the UI's SQLite DB:** it is per user, in-memory by default, and empty when that UI isn't running.
- **Let users write rules without sudo:** that would let any user exempt malware running as themselves from the popups.
