# 0041. Hunting for an intruder

- Status: Accepted
- Date: 2026-12-25

## Context

The daemon tells what happens once it is there, and takes what was there before for normal. The audit ([ADR 0016](0016-audit-and-score.md)) says how well a machine is set up. Nobody answers "is someone already inside?"
(TW-AUD-005).

`rkhunter` and `chkrootkit` do, with lists of names of rootkits of the years 2000 and dozens of warnings on an honest machine. People stop reading them. `unhide` and `debsums` each do one thing well.

## Decision

`tracewarden hunt` goes through what an intruder leaves, once, when asked.

### It only reads

As the audit: it runs no program of a machine that may be compromised, opens no connection, changes nothing. What is on the disk is looked for under a root, so **the disk of another machine**, mounted from a live
USB key, can be looked at with a kernel that is not the intruder's. What runs is only looked at on this one.

A user cannot turn it against root: a file is held first, and opened only if it is an ordinary one, so that a link to a device in a home opens nothing.

### What it looks for, and not who

No list of names or hashes: they are old when they are written. Only what they all have to do.

| | |
| --- | --- |
| Come back | What systemd, cron, udev, the desktop and shells start, down to the script that it runs: one that fetches a program and runs it, gives a shell to another machine, hides what it does, or runs from a temporary or hidden folder |
| Come in | A second root, a login that accepts anything, a PAM module of no package, a service with a password, SSH keys kept elsewhere |
| Not be seen | A process or a module that the kernel knows and that a list leaves out, a function of the kernel put in place of another, a program that passes for a part of the kernel or for a service, or that has no file |
| Take the place of another | Programs, libraries and modules of PAM compared with their packages; those of no package among them; a `sudo` in a home; a library loaded everywhere |
| Be given orders | A shell whose input and output are a connection, a program of no package that reads every packet |

**Hidden processes** are found by asking the kernel for each number up to the highest, four million, with a signal that is not sent. It takes about a second.

### A sign says when it is honest

Each one comes with what it may mean, when it is honest, and what to do first. What is normal on most machines is not a sign, even if intruders do it too: a service made by hand, an SSH key, a driver built on the
machine. **The first two are listed apart**, as a question: *do you know each one?* Only the owner can answer.

There is no score. A machine is not 80 % free of intruders.

### Reading shell without running it

Commands are cut in programs, pipes and substitutions, enough to tell `curl … | sh` from `curl … | jq`. It is not a shell: variables are not followed, and someone who wants to be missed there will be. The text of the line
is shown, so that a person judges.

## Measured

| | Signs | Time |
| --- | --- | --- |
| Fedora 45 Workstation, just installed | none | 1.3 s |
| Debian 13 and Ubuntu 26.04 with GNOME, in a container | 1 medium: files that the container adds | 10 s, disk included |
| The Ubuntu that runs our tests, with hundreds of tools added by hand | 2 | 160 s for a million files, 18 s of processor |
| Fedora again, after fourteen things that an intruder leaves were put there | 13, and the SSH key in its list | 1.1 s |

It takes about 50 MB of memory.

## Not seen

- Someone careful: a program that its owner installed by hand, changed since; a command that hides behind a variable.
- **A rootkit that lies everywhere.** From a live USB key, `--root` sees its files.
- Programs loaded in the kernel with eBPF (TW-KRN-003), the memory of processes (TW-EXE-015), the firmware, extensions of browsers.
- An intruder with root who also changed the database of packages.
- On systems whose packages are not of RPM or dpkg, what is compared with them. It is said.

## Alternatives considered

- **Lists of known malware, or YARA rules**: they find what is already known. TW-FIL-011 may add them.
- **A part of the audit**: an audit is read once and followed. A hunt is run in doubt, takes longer, and its answer is not a list of settings.
- **Running it by itself each day**: the daemon sees things arrive, which is better. A timer may come once we know how honest its signs are on real machines.
