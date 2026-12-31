# 0063. Setting aside what starts a program again

- Status: Accepted
- Date: 2026-12-31

## Context

A program that should not be there comes back: a unit of systemd starts it again, a line of `crontab` fetches it every five minutes, a value of the registry waits for the next session. In December 2026, a poisoned package of PyPI came back through a timer of the user, and 400 packages of the AUR through a
service.

`tracewarden stop` stops it, and the sheet says: look with `tracewarden hunt`, find what brings it back, remove it. That takes someone who knows what a unit is. Whoever does not know deletes the wrong file, or gives up and installs the machine again.

## Decision

### Found from the alert

The story of an alert ([ADR 0062](0062-the-story-of-an-alert.md)) says which programs were there. `tracewarden hunt` already reads all that starts by itself ([ADR 0041](0041-hunting-for-an-intruder.md)). What puts the two together is shown under the alert:

- what **runs a program of the story**, or a script of it;
- what **runs the same command**, for what is only a line of shell;
- what **appeared within two minutes** of something that they did, and is a file of its own: a unit, a shortcut, a script of `cron.daily`.

A file that holds many things, such as `.bashrc`, and that changed at the same time without naming a program of the story is told apart: someone has to look. The programs themselves are shown too, and not chosen: once nothing starts them, they do nothing.

### Nothing is deleted

Each thing goes to a folder of its own, with `entry.json`, that says what it was and how to put it back. It is written before anything is touched. A file keeps its content as it is, and only loses its name and the right to be run.

| What | How it is set aside |
| --- | --- |
| A unit of systemd | Stopped, then taken with its timer and the links that start it |
| A shortcut, a script that is run with others | Taken |
| A line of `crontab`, of the settings of a shell, of `ld.so.preload` | Taken out, and the rest of the file stays |
| A value of the registry | Taken out, with its type |
| A planned task, a service of Windows | Turned off |
| A part of the login, a library loaded by Windows, a filter of WMI | Only told: a mistake would lock its owner out |

Putting it back refuses if something else is there now. A line goes back after the one that was before it.

### By whoever asks, with their own rights

`tw-act` does none of it. It acts on processes, from a closed list, and it can be asked by `tw-core`: writing files anywhere as root would be another thing altogether.

So the command does it, or the application, **with the rights of the person who presses**. What is in their home needs no password: they could do it by hand. What is of the system asks for the one of an administrator, through `sudo`, `pkexec` or the window of Windows.

**Root does not touch what is in a home.** Its owner could put a link there meanwhile, and have root move any file. What belongs to someone else is shown, and left to them. For what is of the system, each folder on the way must be of root, and written by nobody else.

An administrator is never given a path: only the number of an alert, and of what was found from it. The command looks again by itself.

### Where it goes

`~/.local/share/tracewarden/aside`, or `AppData\Local\Tracewarden\Aside`, for what is of a person. `/var/lib/tracewarden-aside`, or `ProgramData\Tracewarden\aside`, for what is of the system: only administrators write there, and everyone sees the list.

## Consequences

- An honest program can be set aside: an alert about Discord finds what starts Discord. It says so, with what it runs, and one click puts it back.
- The content of what was set aside is not hidden from antiviruses, and they may take it. That is their work.
- An alert of Tracewarden may tell that something that starts by itself changed, right after it was set aside. It is true.

## Not found

- What starts it in a way that `tracewarden hunt` does not read: a plugin of an editor, a hook of Git, an extension of a browser.
- What does not name the program: a script that computes the name of another one. If it appeared at the same time, it is shown.
- The process that is still there. It is stopped from its alert, with the other button.
