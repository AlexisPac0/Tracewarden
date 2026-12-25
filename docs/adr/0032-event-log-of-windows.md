# 0032. The event log of Windows

- Status: Accepted
- Date: 2026-12-24

## Context

On Linux, each thing that is watched has a source of its own: journald, fanotify, udev, eBPF. Windows writes nearly all of it in one place, its event log:
programs that start, logins, services, tasks, accounts, what the antivirus did, and even that a log was emptied. It asks for no driver.

Reading it takes unsafe code, that the workspace forbids ([ADR 0031](0031-windows.md)).

## Decision

### The sensor forwards, tw-core reads

As for journald ([ADR 0014](0014-authentication-from-journald.md)). `tw-sensor` sends each record as Windows writes it, in XML, as a `log` event whose source is
`tw-sensor.eventlog`. `tw-core`, without privileges, reads the XML and says what it means. Anyone can choose what is in a record, by the name of an account
or the command of a program, so nothing of it is parsed with privileges.

### One PowerShell that stays

The sensor starts one `powershell.exe`, by its full path, with a script that is part of the sensor. It reads the logs with `EventLogReader`, twice a second, and
writes one record per line. It is what `journalctl` is on Linux.

A tool that is started for each read would not do: Windows writes each program that starts in the log that is read, so watching would feed itself.

### What Windows must be asked to write

By default it says little. The installation turns on, with `auditpol`, by GUID because names change with the language:

| What | GUID | Records |
| --- | --- | --- |
| Programs that start | `0CCE922B` | 4688 |
| Logins | `0CCE9215` | 4624, 4625 |
| Accounts | `0CCE9235` | 4720 |
| Groups | `0CCE9237` | 4732 |
| Services | `0CCE9211` | 4697 |
| Tasks | `0CCE9227` | 4698 |
| Files and keys that are watched ([ADR 0034](0034-homes-of-windows.md)) | `0CCE921D`, `0CCE921E` | 4663, 4657 |

and, in the registry, the commands of the programs in 4688. 1102 and 104, a log that was emptied, and those of Defender are always written.

Of what Defender writes, these are read: what it found (1116), that it was turned off (5001, 5010, 5012), and, among the settings that changed (5007), what
it no longer looks at. A program can add such an exclusion without any command.

**A command can hold a password.** They become readable in the Security log, by administrators only, and in our journal, whose folder has the same
readers.

### Programs and logins are the events we have, the rest is `system`

A `process` event for a program, an `authentication` event for a login, with the services `rdp`, `network` and `console`. So the rules on them need nothing new.

The rest is a new category, `system`: something that was done to the machine. `target.what` says what, among 13 (`service_installed`, `antivirus_off`…), with a name,
a program, a command and a user when they are known.

What a command does is decided in the code of `tw-core`, not in rules. Windows takes `vssadmin`, `VSSADMIN.EXE`, `vss^admin` and `v"ss"admin` for the same thing, and
PowerShell takes base 64: undoing that in each rule would be long and easy to get wrong.

### Paths of Windows in rules

A path that begins with a letter and `:\` is compared as Windows does, without looking at the case, and its separator is `\`.

## What it costs

- About 85 MB of memory for the PowerShell that stays, and 1 % of one core.
- An alert comes up to a second late.
- Windows keeps 20 MB of Security log by default: with programs in it, a few days. Our journal keeps its own copy of what it understood.
- What happens while the sensor is stopped is read when it starts again, unless Windows removed it since.

## What it does not see

- What is typed in a PowerShell that is already open: that is another log, for later.
- A program that writes to memory only, or a driver. That takes ETW or a driver of ours (TW-WIN-010, TW-WIN-014).
- An administrator can turn off what Windows writes, and nothing tells it yet.

## Not chosen

- **`wevtutil`, every few seconds**: it is the program that would fill the log.
- **ETW**: faster and richer, but unsafe code or a crate that few people use, with all the rights.
- **Sysmon**: very good, but it is a driver that the user has to install. Its records can be read the same way later (TW-WIN-007).
