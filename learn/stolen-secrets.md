# Stolen passwords and keys

For the alerts TW-FIL-004, TW-FIL-014 and TW-FIL-015.

## What happened

A program that has no reason to opened a file worth stealing. The alert names the program and the file.

| Alert | What was read | What it opens |
| --- | --- | --- |
| TW-FIL-004 | The passwords or the cookies of a browser | Your accounts. With a cookie, without the password or the second factor |
| TW-FIL-014 | A private SSH key | Every machine and every Git account it is for |
| TW-FIL-015 | The keyring of the desktop, or a GnuPG key | What they hold, once their password is guessed |

Do you know why? Honest reasons:

- you ran a backup, or copied your home;
- you use a browser that is in your home, or one that Tracewarden does not know;
- a tool that speaks SSH by itself: an editor, a file transfer program, Ansible.

Then click on **It is normal** under the alert, in the application, or run `sudo tracewarden approve 1234`, with its number. This program or this script may then do it, and nothing else, until its file changes. For a whole folder, write it in `/etc/tracewarden/config.toml`, then `sudo systemctl restart tw-core`:

```toml
[secrets]
allow = ["/home/alice/firefox"]
```

**Never put `python`, `node`, `bash`, `cat` or `cp` there**: a thief uses them too.

**If you do not know, act now, from another device:**

1. Take this machine off the network, and leave it off: some thieves erase the home when what they stole stops working.
2. In each account that matters, mail first: **sign out everywhere**, then change the password. A stolen cookie works until
   the session is closed, whatever the password becomes.
3. Remove the SSH key from GitHub, GitLab and your servers (`authorized_keys`), and make another.
4. What did you install last? `npm ls -g`, `pip list`, `~/.bash_history`, the extensions of your editor.

## How the attack works

A package, a cracked program or a command copied from a page runs once, as you. It needs no more: your browser and your keys are
yours to read, so they are its too. It copies them, sends them away, and is gone within seconds.

- [T1555.003](https://attack.mitre.org/techniques/T1555/003/): the passwords that the browser keeps.
- [T1539](https://attack.mitre.org/techniques/T1539/): its cookies, so as not to need them.
- [T1552.004](https://attack.mitre.org/techniques/T1552/004/): private keys.

In 2025 and 2026, worms spread that way through the packages of npm: each developer who installed one gave it the keys to publish
the next.

## How to defend

- **Give your SSH keys a passphrase**: `ssh-keygen -p -f ~/.ssh/id_ed25519`. Better, keep them on a security key:
  `ssh-keygen -t ed25519-sk`.
- **Give Firefox a primary password** (Settings, Privacy & Security), or keep your passwords in a manager.
- Install packages without letting them run anything: `npm config set ignore-scripts true`.
- Try what you do not trust in a container or a virtual machine, without your home in it.

**What Tracewarden does:** the kernel holds the program for an instant when it opens one of these files, long enough to know who it is.
It lets it go on: nothing is blocked. The same program is told once in ten minutes for each file.
On Windows, it asks Windows to write who opens them in its event log, and reads it there.

**What it does not see:** a bad extension, or a library slipped into the browser: it is the browser that reads. A program that asks the
keyring for a password, rather than read its file. Tokens of npm, GitHub and clouds have a sheet of their own: `tracewarden learn developer-tokens`.

## Try it in a lab

On your own machine, with a key made for this and used for nothing:

1. `ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_tw_test`, and wait 30 seconds, the time for it to be found.
2. `cat ~/.ssh/id_tw_test > /dev/null`: TW-FIL-014 at once in `tracewarden watch`, with `/usr/bin/cat`.
3. `ssh-keygen -y -f ~/.ssh/id_tw_test`: nothing, as `ssh-keygen` is expected.
4. `rm ~/.ssh/id_tw_test*`.

On Windows the same, in PowerShell: `Get-Content ~/.ssh/id_tw_test` in place of `cat`.

## Go further

- [MITRE ATT&CK T1555.003](https://attack.mitre.org/techniques/T1555/003/), [T1539](https://attack.mitre.org/techniques/T1539/)
- [Unit 42 on the attacks through npm](https://unit42.paloaltonetworks.com/monitoring-npm-supply-chain-attacks/)
- [A stealer of npm packages that looks for keyrings, browsers and SSH keys](https://www.bleepingcomputer.com/news/security/malicious-npm-packages-fetch-infostealer-for-windows-linux-macos/)
- `docs/adr/0022-who-reads-secrets.md`: how the reader is known, and what it costs
