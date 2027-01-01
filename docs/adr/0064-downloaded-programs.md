# 0064. The first run of a downloaded program

- Status: Accepted
- Date: 2026-12-31

## Context

Most thieves of passwords come in the simplest way: their victim downloads them. In December 2026, hundreds of pages of GitHub offered false copies of Slack, of Docker or of drivers. No flaw is used, and the thief needs a few seconds. Tracewarden saw what it did ([ADR 0050](0050-stopping-a-thief-of-passwords.md)), and not that it came in.

Whether a program is bad cannot be told from its file without the lists of an antivirus, which this is not. **What can be told is where it comes from, at the one moment when its owner still knows whether they wanted it.**

What each system says:

- **Windows**: browsers write a stream, `Zone.Identifier`, beside each file, with the page and the address. The Explorer passes it on to what it takes out of an archive. Windows also knows who signed a program.
- **Linux**: freedesktop.org names two attributes for it. Chromium wrote them until 2019, and stopped, as an address can hold a password. Firefox tells it to the desktop, that keeps it for the session of the user. Nothing signs a program.

## Decision

### Told once for each file

TW-EXE-026, `medium`: a downloaded program runs for the first time. The event has the action `first_run`, and two new fields: `target.downloaded_from`, and `target.signed_by` on Windows. They are the reason for `tw.event/5`.

`tw-sensor` remembers each file with its size and when it was written, in `downloads.json`: the next version of a program is told again, and nothing else is. What was on the disk before Tracewarden first looked is noted and not told: an update of ours must not bring an alert for each tool of its user.

Each start is looked at, even one that the journal leaves out because it repeats another within ten minutes ([ADR 0027](0027-which-programs-start.md)): another file can have taken the place of the first. That start is then told too, as the story needs it.

### What is downloaded

- **On Windows**, what has the stream and comes from the Internet zone: programs, and also scripts and installers that a program of Windows opens, by the path in its command.
- **On Linux**, what has one of the two attributes; and **what is in the folder of the downloads of a home**, by its name in thirty languages, three folders deep at most, and not in the middle of a project (`node_modules`, `target`). That is where all browsers put it, and where nobody keeps the programs that they use.

### Who signed it, on Windows only

An alert for each installer of a known maker would be turned off within a week. So Windows is asked who signed the file, and if it knows them, no alert is raised: the event is only in the journal, with the name. PowerShell is asked, which takes a second or two, from another thread and only for a file that is told.

Thieves buy and steal signatures. It is a choice between an alert that is read and one that is not.

### The address

The page is told before the address of the file: people know `github.com` better than the machine that keeps its files. What comes after `?` is cut, and so are a name and a password: an address can hold the key of a private file.

**On Linux, the sensor never asks the desktop.** What Firefox said is with the session of the user, in a file that they can write, and the sensor has all the rights. `tracewarden story` and the application, that run as the user, ask `gio` for it when they show the story.

### In the story

The story of an alert ([ADR 0062](0062-the-story-of-an-alert.md)) now begins where the attack does: this program came from there.

## Consequences

- On Linux, whoever tries an AppImage or a script from their downloads gets one notification for each. That is the price of having no signatures there.
- The address of what was run is in the journal, which is readable by those who may see the alerts.
- One more thing that the sensor reads on Windows for each program that starts outside of Windows and `Program Files`: a stream of a few hundred bytes.

## Not seen

- A program that was moved before it ran, on Linux, or that a command fetched: `curl` writes no attribute unless it is asked to. A script that is fetched and run at once is TW-EXE-024.
- A program that an archiver took out without passing the stream on.
- A package that is installed (`.rpm`, `.deb`): it runs as a part of the system.
- A program that removes its own stream: it has run by then, and was told.
