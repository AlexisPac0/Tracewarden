# 0040. Knowing which programs go to the Internet on Windows

- Status: Accepted
- Date: 2026-12-25

## Context

[ADR 0039](0039-who-goes-to-the-internet.md) tells, on Linux, which programs go out, from a program of ours in the kernel. Windows takes a driver for that, or unsafe code
([ADR 0031](0031-windows.md)). Most thieves of passwords are made for Windows, and run for a few seconds: looking at the connections every two seconds, as for ports
([ADR 0037](0037-who-waits-on-a-port-on-windows.md)), would miss them.

## Decision

### The firewall writes who goes out

The firewall of Windows sees each connection, whether it is asked to refuse something or not. It can write them in a file: the time, the address, the port, and the number of the process. The
installation asks it to, in `C:\ProgramData\Tracewarden\firewall`, that only administrators read. If someone already had it write a log, it goes on in theirs.

The PowerShell that reads the event log ([ADR 0032](0032-event-log-of-windows.md)) reads this file too, every 2 seconds, from where it stopped.

### Who had this number then

The firewall writes about every 13 seconds, so the program is often gone when we read. But Windows writes each program that starts in its event log, with its number and its command. The script keeps the last
few thousand, with the time: Windows gives the number of a process that ended to another, sometimes within seconds. For what started before us, it asks Windows.
What it just read in one waits for the next look, so that the other has caught up.

### The rest is as on Linux

`tw-sensor` finds the script in the command, and remembers whom it told, with the same code. It knows a few more interpreters: PowerShell, `wscript`, `mshta`, and `rundll32`, whose program is a library. What
an installer makes by chance in its folder, `is-K3F0Q.tmp`, does not make it new.

PowerShell that is told what to do without a script is told apart when it goes elsewhere than to a site.

### Rules

- **TW-NET-018** and **TW-NET-019** have the places of Windows. A lot of programs are installed for one user there, in `AppData`, so only `Temp` and folders where nothing is installed are an alert.
- **TW-NET-020** has `mshta`, `wscript`, `rundll32` and their like.
- **TW-NET-021, high**: programs of Windows that have nothing to do on the Internet. Thieves start one, empty it, and put themselves in its place.
- **TW-NET-022, medium**: PowerShell connected to a port that is not of a site. It goes to sites every day, so TW-NET-004 would be wrong most of the time.

## Measured

On Windows Server 2025, in eight minutes: pip, npm, npx, uvx, `go run`, `cargo install`, dotnet, modules of PowerShell, winget, Chocolatey, and the installers of VS Code, Discord, Firefox, Chrome, Zoom, Steam and rustup, as people
fetch them.

- 543 connections were written, in 48 KB, and about 35 programs told.
- 2 medium alerts, once each: `go run`, and a program of the machine that runs our tests. 4 low ones: VS Code, Zoom, rustup, and `go run` again.
- Then 300 programs that each ran for a tenth of a second, while the file filled up and Windows gave 48 numbers twice: all were told, under the right name.
- The PowerShell that stays used 1.2 % of one core, for all that it does, and 94 MB.

## Consequences

- **An alert comes up to half a minute late.** It is to know, not to stop it.
- **Where this PC goes is written on its disk**, up to 1 MB: a few hours to a few days, without the names of the sites. Our journal still has one address an hour for each program at most. Removing Tracewarden removes the file.
- **If the firewall is off, nothing is seen.** Another antivirus may turn it off to put its own. The sensor looks each minute, and says so in its log.
- When the sensor starts, it reads what was written since the machine did, or the last two minutes.
- Two programs that get the same number within one second are taken for one, and more than 10,000 connections in 13 seconds would fill the file twice.

## Not seen

- What ADR 0039 lists: UDP, a program that uses another, one that is known, code without a file.
- **A connection that nobody answered**: the firewall writes those that were made.
- **A script given without its folder**, `python agent.py`: Windows does not write where it was started from. The name is told, and the place is not.
- **What runs in WSL**, or in a virtual machine: it has a network of its own.
- An administrator can turn the firewall off, or stop its log.

## Alternatives considered

- **The records 5156 of the event log**: the same, but they would push out everything else there.
- **ETW**: at once and complete, but unsafe code or a library that few people use, with all the rights.
- **Asking Windows for the connections**: 60 ms each time, and `curl` is done in 120 ms.
- **Sysmon**: it does this well. Its records can be read the same way later (TW-WIN-007).
