# Ransomware

For the alerts TW-FIL-007 and TW-RSP-005, and for `tracewarden stopping`, TW-RSP-013.

## What happened

At least 5 files of one user, named as pictures, documents or text, hold noise since a minute ago: bytes that cannot be told from chance. Someone
encrypted them, or wrote over them. The alert names the programs and the files.

**Did you do it?** Encrypting a folder with `gpg` or `openssl` looks the same. If you did, there is nothing to do.

**If you did not, each second counts.** If TW-RSP-005 says that a program was paused, or ended on Windows, the worst is stopped: `tracewarden pauses` shows it, and you
have time to read. Then, or if nothing was stopped:

1. **Hold the power button until the machine is off.** A normal shutdown takes too long, and files are lost meanwhile.
2. Unplug the backup disk, and take the machine off the network: what is shared on it is encrypted too.
3. Do not start it again. Start from a live USB system, and copy what is left, the encrypted files included: a key is sometimes found
   years later.
4. Look for the name of the ransomware on [No More Ransom](https://www.nomoreransom.org/), by the police of several countries: it has free tools
   for some.
5. Install the machine again, then bring your files back from a backup made before. Change your passwords from another device: thieves often copy
   before they encrypt.

Paying gives no guarantee, and tells them that it works on you.

A power cut also loses what is in memory, where the key may still be. If you know what you are doing, `sudo kill -STOP PID` freezes the program
instead, and saves both.

## How the attack works

It takes no special right: your files are yours to write, so they are for whatever runs as you
([T1486](https://attack.mitre.org/techniques/T1486/)). The program goes from folder to folder, encrypts each file with a key that it sends away, adds
an ending to its name, and leaves a note with a price. It looks for backups first, to erase them
([T1490](https://attack.mitre.org/techniques/T1490/)).

On Linux it is mostly after servers and network disks. It comes in as anything else does: a cracked program, a bad package, a service left open to the internet.

**In real life:** Linux.Encoder.1, in 2015, came in by a flaw in online shops, and began with the homes. In 2021, Qlocker moved the files of thousands of QNAP
network disks into `7z` archives with a password.

## How to defend

- **A backup that is not plugged in.** It is the only thing that works every time. A USB disk, once a week, then unplugged. `restic` and Déjà Dup
  do it well.
- **Snapshots**, which only root can erase. Fedora uses Btrfs, so one takes a second and almost no room:

  ```sh
  sudo btrfs subvolume snapshot -r /home "/home/.before-$(date +%F)"    # make one
  ls /home/.before-*/alice                                               # your files as they were
  sudo btrfs subvolume delete /home/.before-2026-12-01                   # remove an old one
  ```

  It is on the same disk: it does not replace a backup.
- Run what you do not trust in a container or a virtual machine, without your home in it.

For a backup that encrypts files one by one each night, in `/etc/tracewarden/config.toml`:

```toml
[encryption]
allow = ["/usr/bin/gpg"]
```

**Have the program stopped.** At first Tracewarden only says what it would have stopped. It counts the days without a mistake, and proposes to stop for real after fourteen: **Stop them for real** in the application, or

```sh
sudo tracewarden stopping on ransomware
```

`tracewarden stopping` says how the simulation goes, and `simulate` in place of `on` goes back to it.

A paused program keeps all it has in memory, the key too. Nothing is lost if it was a mistake: `tracewarden resume PID` makes it go on, `kill -KILL PID` ends it.

**On Windows**, a program cannot be paused: it is ended, and **what it had not saved is lost**. So give the two weeks of simulation their time. The command is the same, in a terminal of an administrator, without `sudo`.

If it ends a program of yours, go back to the simulation before you start it again. Windows can also refuse the first write by itself, but not until you ask: in Windows Security, Virus & threat protection, Manage
ransomware protection, turn on **Controlled folder access**. A program that Windows does not know cannot change your documents any more, and you allow those you trust.
`tracewarden audit` says if it is on. To end the program that a simulation names, in a terminal of an administrator, with the number that `tracewarden pauses` gives:

```powershell
Stop-Process -Force -Id PID
```

**What Tracewarden does:** the kernel tells it after each file that is written. It looks at the first 4096 bytes of those whose name says what they are, and
keeps nothing of them. The alert comes within a second of the fifth file. Then `tw-act`, which runs as
root and does nothing else, pauses the program that wrote them, or the script that started it. Never the system, nor your desktop. On Windows the alert takes three seconds, and
the name of the program comes from about 200 of your own files, that Windows was asked to watch.

**What it does not see:** `7z` archives with a password, such as those of Qlocker; ransomware that leaves the start of each file as it was; files whose
whole name was changed; a USB disk, or a home that is mounted when you log in; the folder of Steam, whose downloads look the same. A service of the system is not paused, only told.
On Windows, the name is `unknown` when the program changed fewer than two of those 200 files, and nothing is ended.

## Try it in a lab

On your own machine, with files made for this:

1. `tracewarden watch` in a terminal.
2. In another:

   ```sh
   mkdir ~/tw-test && cd ~/tw-test
   for i in 1 2 3 4 5; do head -c 5000 /dev/urandom > "photo$i.jpg"; done
   ```

   TW-FIL-007 at once. Nothing was encrypted: noise is all it takes.
3. `tracewarden pauses`: it would have paused your own shell, which started `head` five times. If you had it stopped for real, this terminal freezes: from another, `tracewarden resume` and the
   number shown.
4. `cd && rm -r ~/tw-test`.

On Windows, in PowerShell, then remove the folder `tw-test` of your documents:

```powershell
$folder = New-Item -ItemType Directory "$HOME\Documents\tw-test"
1..5 | ForEach-Object { $noise = New-Object byte[] 5000; (New-Object Random).NextBytes($noise); [IO.File]::WriteAllBytes("$folder\photo$_.jpg", $noise) }
```

## Go further

- [No More Ransom](https://www.nomoreransom.org/), free tools and advice
- [MITRE ATT&CK T1486](https://attack.mitre.org/techniques/T1486/)
- [How Qlocker made 350 000 dollars in a month](https://www.bleepingcomputer.com/news/security/qlocker-ransomware-shuts-down-after-extorting-hundreds-of-qnap-users/)
- `docs/adr/0029-files-turned-to-noise.md`: how noise is measured, and how to get around it
- `docs/adr/0030-pausing-ransomware.md`: who is paused, and who never is
- `docs/adr/0066-stopping-for-real.md`: when to stop for real
