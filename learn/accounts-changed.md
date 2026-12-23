# Accounts and sudo

For the alerts TW-IDN-003 and TW-IDN-015.

## What happened

| Alert | What changed | What to think |
| --- | --- | --- |
| TW-IDN-003 | `/etc/passwd` (accounts), `/etc/shadow` (passwords) or `/etc/group` (groups) | You added a user or changed a password, or a package did: many add an account for their service. Otherwise, look closely |
| TW-IDN-015 | `/etc/sudoers` or a file in `/etc/sudoers.d` | Packages seldom touch these. If it was not you, someone gave themselves root |

One command can raise several alerts: `useradd` writes to all three files.

To see what changed, compare with the copy that the tools keep beside each file:

```sh
sudo diff /etc/passwd- /etc/passwd
sudo diff /etc/group- /etc/group
awk -F: '$3 == 0' /etc/passwd          # who is root: one line expected
getent group wheel sudo                # who may use sudo
sudo ls -l /etc/sudoers.d
```

The time of the alert helps: `dnf history` on Fedora, `/var/log/apt/history.log` on Debian and Ubuntu,
say what was installed then.

If it was not you, whoever did this has root. Do not only undo the change: save your data and reinstall.
Meanwhile, `sudo usermod -L NAME` locks an account, and `sudo vipw` edits the list. Do not delete a second
account with uid 0 by its name with `userdel`: with its files, it would take those of root.

## How the attack works

Only root can write to these files, so this is not how someone gets in, but how they stay.

- **A new account** ([T1136.001](https://attack.mitre.org/techniques/T1136/001/)), often with a name
  that looks like a service: `sysd`, `backup`, `support`.
- **A second root**: Linux knows root by its number, 0, not by its name. An account `toor` with uid 0
  is root.
- **A group** ([T1098](https://attack.mitre.org/techniques/T1098/)): an old account, added to `wheel`
  or `sudo`. In `docker`, too, a user is as good as root.
- **A line for sudo** ([T1548.003](https://attack.mitre.org/techniques/T1548/003/)):
  `www-data ALL=(ALL) NOPASSWD: ALL` gives root to anyone who breaks into the web server again.

## How to defend

- **Few accounts with a shell**, and few in `wheel` or `sudo`.
- **No `NOPASSWD`** in the rules of sudo, or for one exact command.
- Change the rules with `sudo visudo`, which refuses a file that would lock you out.
- `tracewarden audit` finds a second root, accounts without a password and files anyone can change.

**What Tracewarden does:** it tells that a file changed, within 10 seconds, or at start if it was
stopped. It keeps hashes, never what the files hold: no password leaves `/etc/shadow`.

**What it does not see:** who did it, and which line. Accounts that come from a directory (LDAP, Active
Directory) are not in these files.

## Try it in a lab

On your own machine:

1. `sudo useradd --system --shell /usr/sbin/nologin tw-test`: an account nobody can log in to.
2. Within 10 seconds, `tracewarden watch` shows TW-IDN-003.
3. `sudo userdel tw-test`. That is another change, and another alert.
4. For sudo: `sudo touch /etc/sudoers.d/tw-test`, an empty file, then `sudo rm /etc/sudoers.d/tw-test` a
   little later.

## Go further

- [MITRE ATT&CK T1136.001, Local Account](https://attack.mitre.org/techniques/T1136/001/)
- [MITRE ATT&CK T1548.003, Sudo and Sudo Caching](https://attack.mitre.org/techniques/T1548/003/)
- `man 5 passwd`, `man 5 shadow`, `man sudoers`
