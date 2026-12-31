# System settings

For the alerts TW-FIL-001, TW-IDN-009, TW-SELF-011, TW-SELF-012 and TW-SELF-013.

## What happened

A file that decides how the machine defends itself is not as it was.

| Alert | What changed | What to think |
| --- | --- | --- |
| TW-FIL-001 | Settings of `sshd`, of SELinux, of the linker, of kernel modules | Low: updates do it, and so do you |
| TW-IDN-009 | PAM or `nsswitch.conf`: what a right password is, and where accounts come from | An update, `authselect` or `pam-auth-update` does it. If none ran, it is serious |
| TW-SELF-011 | `/etc/tracewarden`: the settings and the rules | An update of Tracewarden, or you. Otherwise someone is blinding it |
| TW-SELF-012 | `/etc/tracewarden/approvals.json`: what was said to be normal | You, with `tracewarden approve` or the button of the application. Otherwise `tracewarden approve` shows what was added, and takes it back |
| TW-SELF-013 | `/etc/tracewarden/stopping.json`: what is stopped for real | You, with `tracewarden stopping` or the button of the application. Otherwise `tracewarden stopping` shows how it is, and chooses again |

First, was there an update at that time? `dnf history` on Fedora, `/var/log/apt/history.log` on Debian and
Ubuntu. If not:

```sh
sudo rpm -Va --nomtime | grep ' c '     # Fedora: settings that differ from the package's
sudo debsums -ce                        # Debian, Ubuntu: the same
sudo sshd -T | grep -iE 'permitroot|password|authorizedkeys'
getenforce                              # SELinux: Enforcing expected on Fedora
grep -r pam_exec /etc/pam.d /etc/authselect
```

## How the attack works

An intruder with root changes a setting rather than add a program: there is nothing new to find.

- **PAM** ([T1556.003](https://attack.mitre.org/techniques/T1556/003/)) checks each password, for `sshd`,
  `sudo` and the login screen. `pam_permit.so` in the right place accepts any. `pam_exec.so
  expose_authtok` gives each password typed to a program. The malware Skidmap replaced a module of PAM to
  accept a password of its own.
- **sshd**: `PermitRootLogin yes`, or `AuthorizedKeysFile` moved to a place where nobody looks.
- **Protections** ([T1685](https://attack.mitre.org/techniques/T1685/)): SELinux set to
  `permissive`, a rule of Tracewarden removed.
- **The linker** ([T1574.006](https://attack.mitre.org/techniques/T1574/006/)): a folder added to
  `/etc/ld.so.conf.d` gives programs a false library.

## How to defend

- **Keep `/etc` in a history**: with `etckeeper`, `git diff` in `/etc` shows the very line that changed.
- Keep a root session open when you change PAM or `sshd`, and try to log in from another one before you
  close it.
- `tracewarden audit` checks the settings of `sshd` and the protections of the system.

**What Tracewarden does:** it tells which file changed, within 10 seconds, or at start if it was stopped.

**What it does not see:** which line, and who. A module of PAM replaced in `/usr/lib64/security`: `sudo rpm
-V pam` finds it. An intruder with root can also stop Tracewarden, or change what it remembers: against
that, only a copy of the journal on another machine helps.

## Try it in a lab

On your own machine, with files that change nothing:

1. `sudo touch /etc/modprobe.d/tw-test.conf`: empty, no effect.
2. Within 10 seconds, `tracewarden watch` shows TW-FIL-001. Then `sudo rm /etc/modprobe.d/tw-test.conf`.
3. `sudo touch /etc/tracewarden/tw-test`: TW-SELF-011. Then remove it.

Do not try with PAM on a machine you need: one wrong line locks everyone out.

## Go further

- [MITRE ATT&CK T1556.003, Pluggable Authentication Modules](https://attack.mitre.org/techniques/T1556/003/)
- [MITRE ATT&CK T1685, Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/)
- `man pam.d`, `man sshd_config`, `man authselect`, [etckeeper](https://etckeeper.branchable.com/)
