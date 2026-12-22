# Password guessing on the machine

For the alert TW-IDN-012.

## What happened

Three failures of `sudo`, `su` or a console login in 5 minutes, by the same user. `sudo` reports a
whole run only once, so three failures of `sudo` can be up to nine wrong passwords.

Most of the time, it is you with Caps Lock on. If it is not, **someone already runs commands on this
machine** and wants more rights. The alert shows:

- the uid of the user who ran the command (0 for a console login: nobody is logged in yet);
- the accounts tried. For `sudo`, it is the user's own account, since `sudo` asks for your own
  password. For `su`, it is the account they want.

`getent passwd UID` gives the name. If that user is a service (`www-data`, `nginx`, `postgres`), do
not look for a typing mistake: a service never types a password. Something broke into it.

## How the attack works

An attacker who gets in rarely starts as root. They hold a user's session, through a stolen
password or a program that user ran, or a service with a flaw. They then need root to stay, to hide
or to read everything.

Guessing is the simplest way ([T1110.001](https://attack.mitre.org/techniques/T1110/001/)). `sudo` is
the best target, because one password gives both the account and root. Scripts for it try a list of
common passwords in a loop, a few at a time.

PAM makes each failure wait about 2 seconds. That stops millions of tries, not a list of 100.

An attacker with a user's session has better ways than guessing: a fake `sudo` earlier in the
`PATH`, or an alias in `~/.bashrc`, that keeps what you type. This alert does not see those.

## How to defend

- **A password that is in no list.** Four or five random words are enough here.
- **Few users in `sudo`.** On Fedora, `getent group wheel`; on Debian and Ubuntu, `getent group
  sudo`.
- **No password for services**, and no shell: `/usr/sbin/nologin` in `/etc/passwd`.
- **Lock after failures** with `pam_faillock`. On Fedora: `sudo authselect enable-feature
  with-faillock`, then the limits in `/etc/security/faillock.conf`. An attacker can then lock you out
  on purpose, so keep `root` out of it, as it is by default.

**What Tracewarden does:** it warns you. It does not block anything yet.

**What it does not see:** two failures every 5 minutes; graphical logins; programs other than `sudo`,
`su` and `login`. A user can also make up failures of `sudo` and `su`: they can cause a false alert,
in their own name, but not hide a true one.

## Try it in a lab

On your own machine, with your own account:

1. Run `sudo -k`, so that `sudo` asks for the password again.
2. Run `sudo true` with three wrong passwords. Do it three times.
3. Run `tracewarden status`: TW-IDN-012, with your uid and your name.

If you turned on `pam_faillock`, this locks your account for a while (10 minutes by default). Keep a
root session open, or skip this one.

## Go further

- [MITRE ATT&CK T1110.001, Password Guessing](https://attack.mitre.org/techniques/T1110/001/)
- [MITRE ATT&CK TA0004, Privilege Escalation](https://attack.mitre.org/tactics/TA0004/), the other
  ways up
- `man pam_faillock`, `man faillock.conf`, `man sudoers`
