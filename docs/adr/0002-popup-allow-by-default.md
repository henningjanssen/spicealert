# 0002: Popups for new connections, allow when unanswered

- Status: accepted
- Date: 2026-11-22

## Context

A per-program firewall can ask about every new connection, block anything unknown, or only log. Asking is how a human notices "unusual". Blocking by default breaks things while the rules are still young.

## Decision

The default mode is `popup`: ask for each new program and destination pair that no rule covers, and allow the connection when the popup times out. `passive` (never ask) and `strict` (deny when unanswered) can be chosen with `spicealert net mode`. Blocklisted destinations are always denied, whatever the mode.

## Consequences

- Nothing breaks while you are away from the keyboard.
- A connection you didn't answer still went through. Notifications and the UI's event log are how you review it afterwards.
- OpenSnitch's UI defaults to deny when the popup times out. `user-init` must set `global/default_action=1` for each user, or popup mode behaves like strict.
- `passive` needs a rule that allows everything (`spicealert-allow-all`), because OpenSnitch 1.6 asks about every connection without a rule, even with `disable_popups` set. Deny rules still win.

## Alternatives considered

- **Deny by default:** most secure, but noisy and breaks things early on. Available as `strict`.
- **Passive only:** no interruptions, but then "unusual" depends entirely on analyzers. Available as `passive`.
