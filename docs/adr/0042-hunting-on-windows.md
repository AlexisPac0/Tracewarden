# 0042. Hunting for an intruder on Windows

- Status: Accepted
- Date: 2026-12-25

## Context

[ADR 0041](0041-hunting-for-an-intruder.md) answers "is someone already inside?" on Linux. It rests on packages, which say where each file comes from. Windows has none: a program comes from its own site, and nothing keeps the list
of its files.

Most thieves of passwords are made for Windows. Autoruns, by Microsoft, shows every place where something can start, some hundreds of lines, and leaves the reader alone with them.

## Decision

`tracewarden hunt` does the same thing on Windows, with the same words: signs that say when they are honest, and lists for the owner of the machine.

### Who signed it takes the place of packages

Windows signs all that it is made of, and most companies sign what they give. So for each thing that starts by itself, down to the script of PowerShell or the library of `rundll32` that it names:

- made by Microsoft, and where Microsoft installs: left out;
- made by someone else, or by Microsoft and moved elsewhere: in the list, with the name. Moved, an honest program loads what is put beside it;
- signed by nobody: first in the list, and a sign if it is in the folder of Windows, or if it is given passwords;
- **changed since it was signed**: a sign, anywhere.

A program of Windows that is asked for a file elsewhere or for a site is in the list too: `forfiles` and `msiexec` run anything.

### What it looks for

| | |
| --- | --- |
| Come back | The `Run` keys of each session that is open, services, planned tasks, the Startup folders, the settings of PowerShell, what waits in WMI, what opens a session, debuggers put before a program, parts of Windows that a user replaced |
| Come in | A login screen that opens a command line, an account that no list shows, SSH keys |
| See the passwords | What Windows gives them to: the packages of LSA, the providers of logins and of shared folders, libraries loaded everywhere |
| Not be seen | A task without the right to be read, the name of a part of Windows elsewhere, `invoice.pdf.exe`, what the antivirus was told not to look at |
| Be given orders | A command line that is connected, a command that fetches a program and runs it, or that is in a code |

What a command does is judged by the code that judges the new ones ([ADR 0032](0032-event-log-of-windows.md)). It moved to `tw-os`, which both use.

A service made by hand, a program of nobody in `AppData`, a script at login: no sign, since many people have them. They are in the list.

### What it asks Windows

The registry, the tasks and the files are read by us, shortcuts included. Three things are only told to the programs of Windows, so PowerShell and `netstat` are asked, by their full path and without the settings
of anyone: what runs, what waits in WMI, and who signed a file. They come with the machine: an intruder who changed them lies to us, as to all.

### A path is not followed to another machine

An intruder writes these paths. When Windows opens `\\203.0.113.7\a`, it connects, and proves who we are with something that can be used to find our password. So a path on another machine is never opened, nor a link that leads to one.
Something that starts from there is a sign.

## Measured

| | Signs | Time |
| --- | --- | --- |
| Windows 11 that runs our tests | 2: Defender was told not to look at `C:` and `D:`, and a program runs from `Temp`. Both are true | 9 s |
| Windows Server 2025 and 2022, the same | 3: these, and Docker, put by hand in `System32` without a signature | 4 to 8 s |
| Windows Server 2025, with Discord, Steam, Slack, Zoom, Docker Desktop, Dropbox, TeamViewer, Proton VPN and eight more | none more, and 21 more lines in the list, each with a name | 21 s |
| Windows Server 2025, after nineteen things that an intruder leaves were put there | all of them; one, a shortcut to `forfiles`, only in the list | 8 s |
| Windows 11, after sixteen like these, without the best known, since Defender stops what puts them there | the same | 10 s |

About 1,000 things start by themselves there, and 700 files have their signature checked.

## Consequences

- Without the rights of an administrator, the tasks, the settings of others and the exclusions of Defender are not read. It is said.
- **The settings of someone whose session is closed are not read**: they are in a file, and opening it means loading it into the registry, which changes something. It is said.
- `--root` is not there on Windows, for the same reason. The offline scan of Defender does it better.
- Windows may ask for the list of the authorities that it trusts while it checks a signature, as it does each time a program starts. We ask for nothing.

## Not seen

- A library put beside an honest program; what is only in the memory of another; what is signed with a stolen certificate, which is in the list and not a sign.
- Rarer places: monitors of printers, additions of the Explorer and of Office, extensions of browsers, `bitsadmin` jobs. Autoruns shows most of them.
- A rootkit, the firmware.

## Alternatives considered

- **Running Autoruns**: it is not on the machine, may not be given with ours, and shows without judging.
- **Checking signatures ourselves**: it takes unsafe code, or a library that does what Windows does already.
- **A list of known hashes**: old when it is written, and asking a site for each file tells it what this machine has.
