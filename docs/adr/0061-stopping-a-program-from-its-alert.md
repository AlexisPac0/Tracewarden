# 0061. Stopping a program from its alert

- Status: Accepted
- Date: 2026-12-30

## Context

An alert says that a program mines, or that a pasted command runs. The one who reads it wants one thing: that it stops. The sheet says how, with a terminal, the number of a process and a command. By then, whoever is not used to it has given up, or has stopped something else.

Tracewarden stops by itself a tool that controls the machine ([ADR 0052](0052-who-controls-this-machine.md)), and ransomware and thieves once its owner said so ([ADR 0030](0030-pausing-ransomware.md), [ADR 0050](0050-stopping-a-thief-of-passwords.md)). For the rest, a mistake would cost too
much to act alone: [ADR 0058](0058-mining.md) and [ADR 0059](0059-pasted-commands.md) say that a button may come. A person who looks at the alert is the best judge there is.

## Decision

### An alert, and nothing else

The application has a button, and the command is `tracewarden stop NUMBER`, with the number of an alert. Neither can name a process. `tw-core` knows which one its alert is about, and asks `tw-act`.

So a program that gets hold of the local API can only stop what already raised an alert.

An alert has this button when the event says which process did it. On Linux it is the one of the event. On Windows, a program that starts is told by the one that started it, so the event now has the number of both: `target.pid`, in `tw.event/4`. It is also in a `system` event about a command that runs.

### What it started, too

A script that mines is a shell that started a miner, and a pasted command is a PowerShell that started a thief. Stopping only the first would leave the second. So the program is stopped first, then what it started, what that started, and so on, until nothing new is found, 64 at most.
Each one is looked at as if it were alone: what a session lives by, and the desktop, stay.

### Paused on Linux, ended on Windows

As for all that Tracewarden stops:

- **On Linux, paused**, and its connections closed. Whoever pressed too fast loses nothing: **Let it go on**. A program that something starts again when it ends does not come back while it is only paused. **End it** is the button next to it.
- **On Windows, ended**, since nothing there pauses. Its program is also kept out of the network, so that it earns or sends nothing if something starts it again. **Not if it is a part of Windows, what is in `Program Files`, or an interpreter**: without the network, PowerShell or Python would be broken for all that is honest.

### Whose it is

Stopping one's own program asks for no password: each second counts, and any program of the user could already do it. **What belongs to someone else, root included, asks for the one of an administrator.** `tw-core` passes on who asks, as the kernel says it, and `tw-act` compares with the owner
of the process that it holds.

On Windows the API does not know who asks ([ADR 0031](0031-windows.md)). Only whoever is at the screen, and the administrators, can reach it.

### Never

`tw-act` refuses as it does for the others: what a session or Tracewarden lives by, the desktop, a service of the system, and a process that started after the alert: the number was given to another. A tool that controls the machine is the one service that can be named. 16 requests
a minute at most, counted apart from those of the engine: a ransomware must not use up the clicks of its victim.

### What is kept

TW-RSP-010 is written in the journal, `info`: who was stopped, with how many others, and from which alert. `tracewarden pauses` and the screen **What Tracewarden stopped** show it.

## Consequences

- **A third request changes something in the local API**, after cutting the network. A program of the user can press the button for its owner. It can stop only what raised an alert, and that its owner could stop anyway.
- `tw-core`, taken over, can stop programs of the users, with what they started. It already could, one by one.
- An alert keeps the number of its process, in the history that the applications read, for as long as it is there.
- The protocol between `tw-core` and `tw-act` is the third. Both come in the same package, and start again together.

## Not stopped

- **What is already over.** A pasted command often lasts a second. If it left a program behind that has no parent any more, that one is not found from here. It has alerts of its own when it does something, with their button.
- **A line typed in a window of PowerShell**: the file that tells it does not say in which window. Closing it does the same.
- **What starts it again**: a task, a service, a line of `crontab`. The sheet says where to look, and `tracewarden hunt` finds most.
- A service of the system. `systemctl stop`, or the services of Windows, are made for it.
- What a browser does in one of its pages: the whole browser is what would be stopped.

## Alternatives considered

- **Ending on Linux too**: nothing would be left to go back to, and something would often start it again at once.
- **A button in the notification**: it is under the finger of someone who only wants it to go away. The notification opens the alert, where the button is.
- **Any process, by its number**: a kill for all, given to whoever talks to the API.
- **Every process that runs the same file**: right for a miner, wrong for a shell or for Python.
- **All that is in the same control group**, on Linux: a terminal has everything that was started in it.
