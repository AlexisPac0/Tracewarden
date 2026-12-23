# Changed programs

For `tracewarden verify` (TW-FIL-002).

## What happened

A file is not what its package installed. For a setting, that is normal, and they are listed apart. For a program or a library,
there is a reason, or it is serious.

Honest reasons:

- `pip`, `npm` or an installer run with `sudo` wrote over files of the system.
- You, or a guide you followed, replaced a file by hand.
- The disk is failing: other files are damaged too, and `journalctl -k` shows errors.

| What it says | What to think |
| --- | --- |
| not what the package installed | For `ssh`, `sudo`, `ps`, `ls`, a library or a module of PAM: serious until explained |
| something else is in its place | Where does the link lead? `readlink -f` tells |
| runs as its owner (setuid) | A shell or an interpreter with it gives root to anyone. No update does that |
| everyone can write it | Any account of the machine can put its own program there |
| missing | Rarely an attack. The next update may put it back |

To know more about one file:

```sh
rpm -qf /usr/bin/ssh; rpm -V openssh-clients          # Fedora
dpkg -S /usr/bin/ssh; dpkg -V openssh-client          # Debian, Ubuntu
ls -l --time-style=full-iso /usr/bin/ssh              # when did it change?
strings /usr/bin/ssh | grep -E 'https?://|/tmp/'
```

If you cannot explain it, **keep a copy of the file before you repair**: it is the evidence. Then put the package back
(`sudo dnf reinstall openssh-clients`, `sudo apt install --reinstall openssh-client`) and look for how someone became root. If it
was `ssh`, `sudo` or PAM, every password typed since is known.

## How the attack works

Once root, an intruder wants to come back and not to be seen
([T1554](https://attack.mitre.org/techniques/T1554/), Compromise Host Software Binary).

- **To come back**: an `sshd` that accepts a password of their own. The Ebury malware changes a library that OpenSSH loads, and
  steals passwords and keys as they are used. ESET counts about 400,000 servers since 2009.
- **Not to be seen**: a `ps` or an `ls` that leaves out their programs. The first rootkits were just that.

## How to defend

- Do not run `pip` or `npm` with `sudo`: `pipx`, a virtual environment or your home are for that. The list then stays short, and an
  attack stands out.
- Run `sudo tracewarden verify` once now, while you trust the machine, to know what is normal on it.
- Keep the system up to date: becoming root comes first.

**What Tracewarden does:** it compares each file with the hash that the package manager kept, without running any program of the
machine. On Fedora it also compares permissions and owners. TW-FIL-001 watches settings all the time; this one runs when you ask.

**What it does not see:** a file that no package installed, in `/usr/local` or in a home. An intruder who also changed the
database of packages, or the kernel. For the kernel, start from a live USB key, mount the disk, and compare from there:

```sh
sudo mount -o ro /dev/sda3 /mnt      # your own partition; on Fedora, add ,subvol=root
sudo ./tracewarden verify --root /mnt
```

## Try it in a lab

On a machine you can afford to break, or in a container:

1. `sudo tracewarden verify`: note what is there already.
2. `sudo cp /usr/bin/yes /root/yes; echo x | sudo tee -a /usr/bin/yes`: `yes` still works.
3. `sudo tracewarden verify` names `/usr/bin/yes`.
4. `sudo cp /root/yes /usr/bin/yes`, and it does not any more.

## Go further

- [MITRE ATT&CK T1554](https://attack.mitre.org/techniques/T1554/), and [T1014, Rootkit](https://attack.mitre.org/techniques/T1014/)
- [ESET on Ebury](https://eset.com/blog/en/research/ebury-alive-unseen-400k-linux-servers-compromised-cryptotheft-financial-gain/)
- `man rpm`, under *Verify Options*, and `man debsums`
- `docs/adr/0021-files-and-their-packages.md`: how the comparison is made
