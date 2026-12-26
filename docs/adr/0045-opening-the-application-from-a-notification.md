# 0045. Opening the application from a notification

- Status: Accepted
- Date: 2026-12-26

## Context

A notification says what happened in two lines ([ADR 0044](0044-alerts-in-plain-words.md)). Whoever wants to know more had to find the application among the others, then the alert in its list. A click on
the notification is what everyone tries first, and it did nothing.

## Decision

**A click opens the application on what the notification is about**: the alert, the list when it stands for several, or *My PC now* for the webcam and the microphone, which are not in the journal.

### What goes from one to the other

A word: `home`, `alerts`, `machine`, or `alert/` and a number (`tw_cli::screen`). Nothing else is understood, and anything else opens the first screen. No text of the alert is in it: the application asks
`tw-core`, as always.

- On Linux, it is an argument: `tracewarden-app --show alert/12`.
- On Windows, it is an address: `tracewarden:alert/12`. The installer registers that name with the application, as Windows asks for a program that stays there after the notification.

**A web page can open such an address too**, if the person agrees when the browser asks. It can then show them their own alerts, and learns nothing. That is why it is only a number.

### One window

The first start listens, before it has a window, on a local socket, in the folder of the session (`$XDG_RUNTIME_DIR`) or in the profile of the user on Windows: no one else opens it, and it is not a port. The next start writes its
word there and ends. If nobody answers within two seconds, it opens a window of its own. A click must never do nothing.

On Linux, the window is taken away and shown again to come to the front. Wayland does not let a program raise its own window, but shows a new one in front.

### Linux: `notify-send` waits

With `--action`, `notify-send` stays there until the notification is clicked or closed, and prints which. `tracewarden watch --notify` reads that, and starts the application with `systemd-run --user`: it must
not end with the service that sends the notifications.

- **The ten last ones wait**, each with one small program. An older one is still in the list, and a click on it does nothing.
- **An older `notify-send` (before 0.8)** does not know this option. The notification is then shown without it.
- **Without the application**, nothing changes.

### The page is told, it does not ask

The page of the application has a fifth function, `follow`, which only receives: a screen, and the number of an alert. It still cannot change anything ([ADR 0026](0026-a-desktop-application.md)).

## Consequences

- An alert is known by its number. If the journal was started again since, the number may be the one of another alert, or of none: the application then shows the latest.
- Whoever runs as the user can open the window on any screen. They could already start the application.
- Clicked in the list of GNOME, a notification opens its alert under that list, which stays there until the next click elsewhere or Escape.
- After the service of the notifications restarts, those that were there before cannot be clicked any more.

## Alternatives considered

- **`desktop-entry`**, a hint with which the desktop opens the application by itself: GNOME then takes the notification away as soon as `notify-send` ends. It would also only open the first screen.
- **A D-Bus library (`zbus`)**: one connection instead of ten small programs, for about 40 more crates in the program that everyone runs ([ADR 0015](0015-notifications-from-the-user-session.md)).
- **The plugins of Tauri** for one window and for addresses: they bring D-Bus too, and give the page more than it needs.
- **The token of Wayland** that lets a window come to the front: it needs the bindings of its library, nine more crates, for what showing the window again does.
- **A program of ours in the background** that answers Windows: one more to keep, when an address does the same.
