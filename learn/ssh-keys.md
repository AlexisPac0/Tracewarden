# SSH keys

For the alerts TW-IDN-004 and TW-IDN-014.

## What happened

| Alert | What Tracewarden saw | What to think |
| --- | --- | --- |
| TW-IDN-004 | `~/.ssh/authorized_keys` of a user was created or changed, or `~/.ssh/rc`, which `sshd` runs at each login | Did you add a key, or run `ssh-copy-id` to this machine? If not, someone gave themselves a way in |
| TW-IDN-014 | `~/.ssh`, or the keys file, is now a link to somewhere else | Some people keep their settings in one folder and link to it. If you do not, someone hides the keys that `sshd` really reads |

The alert names the file, not who changed it: Tracewarden compares the file with what it was. If you do
not know the change:

1. Read the file: `sudo cat /home/NAME/.ssh/authorized_keys`. One key per line, with a comment at the
   end that anyone can write as they like. `ssh-keygen -lf FILE` shows the fingerprint of each.
2. Remove the lines that are not yours, then end the open sessions: a session outlives its key. `who`,
   then `loginctl terminate-session ID`.
3. Find how they came in: `tracewarden status`, `last`, and `journalctl -t sshd -t sshd-session`.
   Whoever wrote this file already had the rights of that user, or root.
4. Look for the rest. A key is seldom left alone: see `tracewarden learn persistence`.

## How the attack works

`sshd` lets in whoever holds the private half of a key listed in `authorized_keys`. One line is enough,
it asks for no password, and **changing the password does not remove it**
([T1098.004](https://attack.mitre.org/techniques/T1098/004/)).

So it is among the first things an intruder does, by hand or not: the malware of TeamTNT, which mines
cryptocurrency on servers, adds its own key to keep the machine. A flaw that only lets someone write a
file is enough too: written there, it becomes a login.

`~/.ssh/rc` is less known. `sshd` runs it at each login, with the rights of the user.

## How to defend

- **Know your keys.** Few of them, each with a comment that says which machine it is from.
- **No keys for services**: accounts such as `www-data` need no `.ssh`.
- **Limit what a key can do**, at the start of its line: `from="192.168.1.0/24"`,
  `command="/usr/bin/backup"`, `restrict`.
- `PermitUserRC no` in `/etc/ssh/sshd_config` if nobody uses `~/.ssh/rc`.
- `tracewarden audit` says who can write to these files.

**What Tracewarden does:** it looks every 10 seconds, even at homes closed to others, and tells at start
what changed while it was stopped. It does not remove a key.

**What it does not see:** keys behind a link (that is why TW-IDN-014 tells you of the link); keys kept
elsewhere, with `AuthorizedKeysFile` or `AuthorizedKeysCommand` in the settings of `sshd`; homes that are
not on this machine's disk when it looks.

## Try it in a lab

On your own machine:

1. `mkdir -p ~/.ssh && chmod 700 ~/.ssh`
2. `echo "# test of Tracewarden" >> ~/.ssh/authorized_keys`: a comment, which opens nothing.
3. Within 10 seconds, `tracewarden watch` shows TW-IDN-004 with the path of the file.
4. Remove the line with a text editor. That is another change, and another alert.

## Go further

- [MITRE ATT&CK T1098.004, SSH Authorized Keys](https://attack.mitre.org/techniques/T1098/004/)
- `man sshd`, the parts AUTHORIZED_KEYS FILE FORMAT and SSHRC
- `man ssh-keygen`
