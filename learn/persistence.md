# What starts by itself

For the alerts TW-EXE-008 and TW-EXE-009.

## What happened

| Alert | What Tracewarden saw | What to think |
| --- | --- | --- |
| TW-EXE-008 | `/etc/ld.so.preload` was created or changed | **Critical.** The libraries it names are loaded into every program, root's included. Almost no machine has this file, and rootkits love it |
| TW-EXE-009 | A file that starts something was added or changed: cron, a systemd unit, a udev rule, a script of the shell | Installing or enabling a program does this all the time. Look at the path: does it match what you just did? |

To look at it:

```sh
cat PATH                                 # what does it run? From /tmp, /dev/shm or a home, it is bad
rpm -qf PATH                             # which package it is from (Debian: dpkg -S PATH)
systemctl cat NAME.service               # a whole unit, with what was added to it
systemctl list-timers --all
```

For TW-EXE-008, do not trust what the machine shows: the library may hide files and processes from `ls` and
`ps`. Some protection programs do use this file. If you know of none, cut the network, then look at the
disk from another system, such as a live USB stick.

## How the attack works

A program that an intruder runs ends with the session, or when the machine restarts. To be back without
breaking in again, they have the system start it. There are dozens of ways, and these are the most used:

- **Cron** ([T1053.003](https://attack.mitre.org/techniques/T1053/003/)): a line that downloads and runs
  a script every few minutes. Removed, it comes back, since the script writes it again. Kinsing, which
  mines cryptocurrency, does this.
- **systemd** ([T1543.002](https://attack.mitre.org/techniques/T1543/002/)): a service with a name that
  looks ordinary, or, harder to see, a small file in `/etc/systemd/system/sshd.service.d/` that adds a
  command to a service that was always there.
- **Shell scripts** ([T1546.004](https://attack.mitre.org/techniques/T1546/004/)): `/etc/profile.d/` runs
  at each login, root's included.
- **udev**: a rule runs a command as root when a device appears, and some appear at each start.

`/etc/ld.so.preload` ([T1574.006](https://attack.mitre.org/techniques/T1574/006/)) goes further. The
library it names is inside every program and can change what they see. Rocke, another miner, used it to
hide its own process.

## How to defend

- **Root for as few programs as you can**: all of these files belong to root.
- **Know what is normal**: `systemctl list-unit-files --state=enabled` and `ls /etc/cron.*`, once, on a
  clean machine.
- **Compare with the packages**: `sudo rpm -Va` on Fedora, `sudo debsums -c` on Debian and Ubuntu, list
  the installed files that changed.
- `tracewarden audit` finds files run by root that others can change.

**What Tracewarden does:** it looks every 10 seconds, and tells at start what changed while it was stopped.
A file removed raises no alert: it is in the journal.

**What it does not see:** what a user starts for themselves (`~/.bashrc`, `~/.config/systemd/user`,
`~/.config/autostart`), units in `/usr/lib/systemd/system`, `at` jobs, and a script changed in place that an
old cron line already runs.

## Try it in a lab

On your own machine, with files that do nothing:

1. `echo "# test of Tracewarden" | sudo tee /etc/profile.d/tw-test.sh`: a comment, a login runs nothing.
2. Within 10 seconds, `tracewarden watch` shows TW-EXE-009. Then `sudo rm /etc/profile.d/tw-test.sh`.
3. `sudo touch /etc/ld.so.preload`: empty, it loads nothing. TW-EXE-008, critical. **Check first that the
   file does not exist**, then remove it with `sudo rm /etc/ld.so.preload`. Never write to it: a wrong line
   can disturb every program.

## Go further

- [MITRE ATT&CK TA0003, Persistence](https://attack.mitre.org/tactics/TA0003/), all the ways to stay
- `man 5 crontab`, `man systemd.unit`, `man ld.so` (the part FILES)
