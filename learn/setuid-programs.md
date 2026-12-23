# Programs with more rights

For the alerts TW-EXE-010 and TW-EXE-018.

## What happened

A program now runs with rights that whoever starts it does not have, and it did not before. The alert names the file and which rights:

| `target.privilege` | The program |
| --- | --- |
| `setuid` | runs as its owner, nearly always root |
| `setgid` | runs with its group |
| `capabilities` | has some of the rights of root |

| Alert | What to think |
| --- | --- |
| TW-EXE-010 | Medium: did you just install something? `ping`, Wireshark, VirtualBox and browsers need it |
| TW-EXE-018 | High: it is in a home, in `/tmp` or `/var`, or it is a shell or a tool that gives one. No package does that |

Honest reasons for the second:

- you ran `sudo setcap cap_net_bind_service=+ep` on `node` or `python3`, to use port 80. It is then so for every user and every script;
- an Electron program asked you for `sudo chmod 4755 chrome-sandbox`;
- you follow a course on security.

To look at it:

```sh
ls -l PATH; getcap PATH                # an "s" in rws is the bit
rpm -qf PATH                           # which package it is from (Debian: dpkg -S PATH)
sha256sum PATH /usr/bin/bash           # the same as a shell?
```

**If you do not know, do not run it. Take its rights away, and keep it**: it is the evidence.

```sh
sudo chmod u-s,g-s PATH; sudo setcap -r PATH
```

Only root can give such rights on a program of root. So **someone was root**: see what else changed that day with `tracewarden learn persistence`
and `sudo tracewarden verify`, and change your passwords from another device.

## How the attack works

`sudo` must run as root before it knows who you are, so its file says so: it belongs to root, with the *setuid* bit. An intruder who
is root for one minute can do the same with a copy of `bash`, and leave. From any account, even one without a password, running it
opens a shell of root.

- [T1548.001](https://attack.mitre.org/techniques/T1548/001/): it also works with tools nobody thinks of. `find`, `vim` or `tar` run
  another program or read any file when asked: with the bit, they do it as root.
- A capability is quieter: `cap_setuid` on `python3` gives the same, and `ls -l` shows nothing.

## How to defend

- **Know what is there today.** Tracewarden takes it as normal. There are about thirty, all in `/usr`, and each is from a package:

  ```sh
  sudo find / -xdev -type f -perm /6000 -exec rpm -qf {} + | sort | uniq -c     # "not owned" is worth a look
  sudo getcap -r / 2>/dev/null
  ```

- For port 80 in development, use a port above 1024, or `sudo sysctl net.ipv4.ip_unprivileged_port_start=80`, rather than `setcap`.
- Remove the programs you do not use: each of these is a door if it has a flaw.
- `/tmp` and USB sticks are mounted `nosuid` on Fedora: the bit does nothing there. Leave it so.

**What Tracewarden does:** it looks at the usual folders every 30 seconds, and at the whole disk every 4 hours, with pauses. What was there the
first time is taken as normal, and copies of it.

**What it does not see:**

- one that is there for less than 30 seconds, or 4 hours in a folder where nobody looks;
- a flaw in a program that has these rights honestly, such as `sudo` in 2021 (CVE-2021-3156): keep the system up to date;
- one that runs as you, or as another person of this machine.

## Try it in a lab

On your own machine, with a program that does nothing:

1. `tracewarden watch` in one terminal.
2. `sudo install -m 4755 /usr/bin/true /var/tmp/tw-test` in another: TW-EXE-018 within 30 seconds. `true` only says yes, even as root.
3. `sudo rm /var/tmp/tw-test`.

**Do not try it with `bash`**: until you remove it, anyone on this machine is root.

## Go further

- [MITRE ATT&CK T1548.001](https://attack.mitre.org/techniques/T1548/001/)
- [GTFOBins](https://gtfobins.github.io/): what each ordinary tool gives when it runs as root
- `man 7 capabilities`
- `docs/adr/0025-programs-with-more-rights.md`: how the disk is gone through, and where it is not
