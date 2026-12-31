# A program that you had stopped

For the alert TW-RSP-010, for `tracewarden stop` and for `tracewarden clean`.

## What happened

Someone had a program stopped from its alert: with **Stop this program** in the application, or with `tracewarden stop` and the number of the alert. What it had started was stopped with it.

- **On Linux it is paused.** It does nothing more, its connections are closed, and it loses nothing: it can go on where it was.
- **On Windows it is ended**, as nothing there can be paused. Its program may not go to the network any more, unless it is a part of Windows, in `Program Files`, or a program that runs scripts, such as Python.

**It was a mistake?** In the application, under **What was stopped** in *My PC now*, let it go on. On Linux, in a terminal, with the number that `tracewarden pauses` gives:

```sh
tracewarden resume 4242
```

On Windows, start it again. If it is kept out of the network, let it in at the same place, with the password of an administrator.

**It was not?** Stopping it is only the first step:

1. **End it for good**, on Linux: the button next to the other one, or `tracewarden stop 812 --end` with the number of the alert.
2. **Look for what would start it again**: the button under the alert, or `tracewarden clean 812`. It shows what runs this program by itself, and sets it aside if you say so. Nothing is deleted: **What was set aside**, in *My PC now*, puts it back. If it finds nothing and the program comes back,
   `sudo tracewarden hunt` shows all that starts by itself.
3. **Look at the alerts that came before**, and at their sheets. If something was read, change it from another device.

You did not do it? Ask whoever uses this machine. If nobody did, look at the alerts that came before.

## How the attack works

A program that should not be there is rarely alone. Something starts it again when it stops:

- [T1053.003](https://attack.mitre.org/techniques/T1053/003/): a line of `crontab` fetches it again every minute.
- [T1543.002](https://attack.mitre.org/techniques/T1543/002/): a service of the user or of the system starts again each time that it ends.
- [T1053.005](https://attack.mitre.org/techniques/T1053/005/): on Windows, a planned task has the name of an update.
- [T1547.001](https://attack.mitre.org/techniques/T1547/001/): a key of the registry waits for the next session.

**In real life:** Kinsing, a miner of servers known since 2020, has `crontab` fetch and run its script every minute. Whoever ends it sees it come back before they have closed the window. Its version for Windows does the same with a task called *Update service for Windows Service*.

That is why Tracewarden pauses it on Linux: what is paused is still there, so nothing starts it again while you look for the rest.

## How to defend

- **Stop first, look after.** On Linux nothing is lost by it, so a doubt is enough.
- **What was read is gone.** Stopping a thief of passwords a minute later saves nothing: change them.
- If you are not sure what it is, cut the network too: `tracewarden learn network-cut`.

**What Tracewarden does:** it stops the program of the alert first, then what it started, and what these started, until nothing new is there. Each one is looked at: the desktop, what your session lives by and the services of the system stay. No password is asked for your own programs, as each second counts. For those of someone else, that
of an administrator is.

**What it looks for next:** what runs a program of the alert by itself, or runs the same command, or appeared within two minutes of what they did. A file that holds many things, such as `.bashrc`, only loses the lines that name the program.

**What it does not do:** stop what is over already. A command that was pasted often lasts a second, and what it left behind has no link with it any more: it has alerts of its own when it does something. A line typed in a window of PowerShell has no button: close the window.

## Try it in a lab

On your own machine. This sleeps for ten minutes, with an option that only miners have, and mines nothing:

1. `python3 -c "import time; time.sleep(600)" --donate-level=1`, and TW-EXE-013 comes at once.
2. Click on **Stop this program** under the alert, or run `tracewarden stop` with its number, that `tracewarden watch` shows.
3. `tracewarden pauses` shows it, and how to let it go on.

On Windows, the same with `python`.

## Go further

- [Kinsing, step by step, by Aqua](https://www.aquasec.com/blog/threat-alert-kinsing-malware-container-vulnerability/)
- [Kinsing on Windows, by Akamai](https://www.akamai.com/blog/security/kinsing-evolves-adds-windows-to-attack-list)
- [MITRE ATT&CK, how programs stay](https://attack.mitre.org/tactics/TA0003/)
- `docs/adr/0061-stopping-a-program-from-its-alert.md`: what can be stopped, and who may ask
- `docs/adr/0063-setting-aside.md`: what can be set aside, and how it is put back
