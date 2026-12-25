# 0015. Desktop notifications from the user's session

- Status: Accepted
- Date: 2026-12-22

## Context

An alert nobody sees is useless, and `tracewarden status` only helps those who think of running it.
TW-UI-003 asks for desktop notifications. `tw-core`, which raises the alerts, is another user, runs
without a desktop, and must stay that way ([ADR 0002](0002-three-process-privilege-separation.md)).

## Decision

- **`tracewarden watch --notify` runs in the user's session**, started by a systemd user unit. It
  asks the local API for the status, like any client, and shows what is new. `tw-core` does not
  know about it, and it needs no right but to belong to the API group.
- **It asks every 2 seconds** rather than being told. The API keeps its one read-only request per
  connection ([ADR 0010](0010-local-status-api.md)): no long connection to hold, bound and
  time out in the daemon, for a delay nobody notices.
- **Silence means that nothing happened.** `watch` also says when alerts did not fit in an answer,
  and when `tw-core` stops answering. An intruder with root stops the agent first; the notifier is
  another process, of another user, that notices.
- **`notify-send` shows them**, by its full path, one run each. It is there on every common desktop
  and spares a D-Bus library.
- **At most 5 per minute, and 5 more for what is serious**, then one that counts the others: small alerts must not take the
  place of a serious one. What one act raises at once, such as the three files that a new account changes, is one notification.
  Losing `tw-core` is always told.

The text of an alert holds what an attacker typed. It is escaped as everywhere (`tw_schema::escape`),
then for the desktop, which reads `<b>` as markup, then for `notify-send`, which reads `\n` or `\377`
as escapes. The last one is not only cosmetic: a username holding `\377` crashes `notify-send`, checked
with version 0.8.3, so its own alert would never show.

## Consequences

- Nothing to configure in the daemon, and no notification on a machine without a desktop. Those go
  through TW-RSP-003 (ntfy, e-mail, webhook), which needs the network and is another decision.
- A user outside the API group gets a notification that says so.
- An intruder with the user's own rights can stop the notifier. The journal still has the alerts.

## Alternatives considered

- **`tw-core` calling into each session's D-Bus**: a daemon that enters users' sessions needs rights
  it should not have.
- **A D-Bus library (`zbus`)**: about 40 more crates for one method call.
