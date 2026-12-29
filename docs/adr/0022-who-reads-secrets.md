# 0022. Knowing who reads secrets

- Status: Accepted
- Date: 2026-12-23

## Context

Most malware on a personal computer steals passwords and leaves. A package of `npm`, a cracked program or a false
"update" opens the passwords and cookies of the browser, the SSH keys and the keyring, sends them away, and is gone in a
second. A cookie opens an account without its password or its second factor.

These files have few honest readers: the browser reads its own. TW-FIL-004 tells when anything else opens them. For
that, the program that opens a file must be known, and it may live for a thousandth of a second.

It lands in steps: the events, the source in `tw-sensor`, then the rules.

## Decision

### The kernel asks before it opens

`fanotify` tells which process opens a file. It can tell it after the fact, or **ask first, and wait for the answer**.
We measured both with `cat`, a thousand times: told after, the program was already gone 97 times out of 100. Asked
first, it was identified each time, and waited 30 microseconds.

So `tw-sensor` is asked, notes who it is, and **always answers yes**. Nothing is refused. A program cannot hide by being
fast, nor by turning into another one right after.

Only the files watched and their folders are concerned: a few dozen, not every file of the machine.

### Nobody waits for long

A program that waits for an answer that never comes is stuck. So:

- one thread does nothing but answer. It reads two things in `/proc`, which is in memory, answers, and leaves the rest to
  another thread. It never opens a watched file, nor anything on a disk;
- when `tw-sensor` stops or crashes, the kernel lets everyone through at once;
- when it is frozen, **systemd kills it after 10 seconds** without a sign of life, and starts it again.

### Which files

| `target.secret` | Files, in each home |
| --- | --- |
| `browser` | the passwords, their key and the cookies of Firefox and its family, Thunderbird, Chrome, Chromium, Brave, Edge, Vivaldi and Opera, installed from packages, Flatpak or Snap |
| `ssh_key` | `~/.ssh/id_*`, but not the public halves |
| `keyring` | GNOME Keyring, oo7 and KWallet |
| `gpg_key` | the private keys of GnuPG |

The files themselves are watched, so a hard link or a new name leads to them all the same, and so are their folders, as
browsers replace these files by new ones. As in [ADR 0017](0017-watching-files.md), homes are hostile ground: no link is followed.

### A program is a file, not a name

A process says which program it runs, and can lie: in a mount namespace of its own, which any user can make, it can place
`python` at `/usr/lib64/firefox/firefox`. So the sensor compares **the file the process runs with the one that is really
at that path**. `actor.exe` is:

- the path, when they are the same file, or when the file was replaced by an update since;
- for Flatpak, whose programs live in a world of their own under `/app`, the path of the same file on the machine;
- for an AppImage, the AppImage (since 0.3.0, below);
- otherwise `/proc/<pid>/root/…`: true, and in no list of honest programs.

A rule can thus trust a path that only root can write.

### An AppImage is one file

An AppImage shows what it holds in `/tmp/.mount_…`, a new folder each time, that even root cannot look into, and starts the program that is in it. Its path was told as it is: each start of an editor raised seven alerts about a program in a temporary folder,
that nobody could approve, as the path was never the same again.

What is in that folder comes through FUSE: a process of the AppImage answers for each file. **The kernel numbers this line, and says the number on both sides**: as the disk that the program is on (`/proc/<pid>/maps`), and for the open `/dev/fuse` of
the process that answers (`/proc/<pid>/fdinfo`, since 2025). So the sensor goes from the program to the process that answers, and from there to its file, which it checks as any other. `actor.exe` and `target.exe` are then `/home/alice/Applications/Editor.AppImage`, for
all that it holds.

On an older kernel, which does not say the number of an open `/dev/fuse`, it is the only AppImage that runs, or nobody.

A program made for it can lie: it opens the line itself, then starts an honest AppImage that keeps it open. It would pass for this one. It could as well slip a library into it, which nothing here sees either.

### Rights: a powerful one, given up at once

Asking the kernel for this takes `CAP_SYS_ADMIN`, nearly all of root. **It is needed for one call**, when the sensor starts.
It is made first, and the right is given up for good before anything else happens. Adding files later does not need it.

Reading which program a process of another user runs takes `CAP_SYS_PTRACE`, which is kept. It would let the sensor, once
taken over, read the memory of others. It could already read `/etc/shadow` and the keys of root: this is not a new kind of
trust, but it is more of it. Its system calls stay filtered: `ptrace` and its like are refused.

### Each reader is told once in ten minutes

A browser opens its cookies all day. The same program, user and file are told once in ten minutes.

### The owner's programs

Someone who runs a browser from their home, or a backup of it, adds the program to `[secrets] allow` in the configuration of
`tw-core`. Rules are replaced by updates; the configuration is not.

## Consequences

- **What runs inside the browser is the browser.** A bad extension, a library slipped in with `LD_PRELOAD`, or a browser driven
  from outside are not seen. Neither is a thief that asks the keyring over D-Bus rather than reading its file.
- An alert is not a lock: the passwords are read by then. Its owner knows within a second which ones to change, instead of never.
- Backups and `cp` by hand raise an alert.
- If more programs open these files than the queue of the kernel holds (16 384), some are not told. The log says so.
- The kernel must have `CONFIG_FANOTIFY_ACCESS_PERMISSIONS`: Fedora, Debian, Ubuntu and Arch do. Without it the source says so and
  stops; the others go on.

## Alternatives considered

- **Told after the fact**: see above. An alert that says "someone" helps nobody.
- **eBPF**: sees every opening on the machine without making anyone wait. It is the right tool for programs that start and
  connections, where everything counts, and comes with them in P2. For forty files, it would run at each opening of every
  file, and need a compiler of its own to build Tracewarden.
- **`fanotify` on the whole disk**, as `fapolicyd` does: every program would wait for us.
- **Refusing**: tempting, as the answer could be no. A mistake would lock someone out of their browser. It takes weeks of
  trust first, as for bans ([ADR 0019](0019-bans-simulated-first.md)).
