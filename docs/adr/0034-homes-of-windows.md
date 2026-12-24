# 0034. Passwords and ransomware on Windows

- Status: Accepted
- Date: 2026-12-24

## Context

On Linux, the kernel tells which program opens a password ([ADR 0022](0022-who-reads-secrets.md)) and which file was just written
([ADR 0029](0029-files-turned-to-noise.md)). On Windows, that takes a driver, or code that calls the system in ways we forbid ourselves
([ADR 0031](0031-windows.md)).

## Decision

### Windows says who opened a file

Each file of Windows can have audit rules: "write in the event log whoever reads this". `tw-sensor` puts one on each password, key and token of the homes, in the same
places as on Linux. The records come with those of [ADR 0032](0032-event-log-of-windows.md), and `tw-core` knows by the path what was read (`tw_os::secrets`).

The rules on them are the same as on Linux, TW-FIL-004 and 014 to 019, with the programs of Windows that have a reason. A path in a rule can name what is in the
home of anyone: `C:\Users\*\AppData\...`. Such a program can be changed by its user, so only its own file is trusted, never its folder.

The script that reads the event log also puts the rules. It looks at them each half minute: a program that saves a file anew loses its rule. It asks the same for the keys
`Run` and `RunOnce`, and for the Startup folders, which TW-WIN-003 is about.

### Files turned to noise, as on Linux

The folders of each user are watched with `notify`, the usual library in Rust. When a file changes whose name promises something, its first 4096 bytes are read two seconds
later, with the same test as on Linux. A file that is only in the cloud is not read: that would fetch it.

### Who did it: the witnesses

Windows does not say who changed a file in a watched folder. An audit rule on every file would, but it would fill the event log each time someone works.

So 200 ordinary files of each user get a rule: the **witnesses**. They are spread over the folders, the first and the last of each. A ransomware goes through all of them,
and someone who works changes one or two. When a file is found turned to noise, whoever changed it, or else at least two witnesses of the same home in the last minute, is
named. The rule itself does not need the name: it counts by user.

Nothing is added to a home, and no file is changed but for its audit rules, which the removal of Tracewarden takes off.

## What it costs

Measured on a machine of the CI, not optimised: less than 1 % of one core at rest. Three browsers, `npm ci`, a clone and a build in the documents took 2 seconds of
`tw-sensor`, and raised no alert. A browser that starts is four or five records.

## What it does not see

- **A copy of the disk**, or of the shadow copies: the files are not opened.
- **A password that a program asks Windows for**, instead of reading the file.
- **Who encrypts, when fewer than two witnesses were changed**: the alert says `unknown`.
- **Some files, when thousands change at once**: `notify` keeps 16 KB of changes for each folder, and says nothing when it is full. The rule needs five.
- A home in the first half minute after it was made, and the profile of a user who is not in `Users`.
- What a user takes off: an audit rule can only be changed by an administrator, but a file can be copied under another name, and the copy has none.

## Not chosen

- **False files to open**: they work, but Windows shows them, and synchronises them. They may come with TW-FIL-005.
- **An audit rule for every file of the disk**, which Windows can do in one command: the event log would be full in minutes.
- **ETW**: it says who writes each file, and needs the code that ADR 0032 left for later.
- **Ending the program at once**: Windows has no way to pause a process that we can call. A mistake would lose what was not saved. Controlled folder access, which comes with
  Windows, refuses the write itself: `tracewarden audit` says if it is on.
