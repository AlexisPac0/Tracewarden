# 0025. Finding programs that run with more rights

- Status: Accepted
- Date: 2026-12-23

## Context

Some programs run with rights that whoever starts them does not have. `sudo` is one: its file has the *setuid* bit and belongs to
root, so it runs as root. Others have a *capability*, one of the rights of root.

A machine needs about thirty. **One more is the simplest way to come back as root**: an intruder who was root once leaves a copy of
`bash` with this bit, and any account opens it later. TW-EXE-010 says when a new one appears, anywhere on the disk.

It lands in steps: the event, the source, then the rules.

## Decision

### `tw-sensor` goes through the disk

The bit is on the file, and the file can be anywhere, so every file must be looked at. Closed folders take root to enter.

- **Every 30 seconds**, the folders where such programs are, and where anyone can write: `/usr/bin`, `/usr/local`, `/var/tmp` and a few
  more. A few thousand `stat` calls, in memory.
- **Every 4 hours, and a while after each start**, the whole disk, with pauses. `updatedb` has done the same every day on most
  machines for decades. Half a million files take 5 seconds of one
  processor, spread over 35.

Nothing is opened but folders, from one to the next by their handle: a user who swaps a folder for a link while it is looked at leads
nowhere. Only a program that has such rights is read, to have its hash.

### Where it does not go

- **File systems where the bit does nothing** (`nosuid`), as `/tmp` and USB sticks on Fedora, those of the network, and the images of
  snaps, which nobody can write.
- **A folder of root that others cannot enter**, such as `/root` or the images of Docker: what is inside gives nothing to anyone but
  root. If it opens one day, what is inside is new that day.

### What counts

| `target.privilege` | The file |
| --- | --- |
| `setuid` | runs as its owner, an account of the system (below 1000) |
| `setgid` | runs with its group, one of the system |
| `capabilities` | has at least one, for this machine and not for a container |

Accounts of people are left out: containers without root are full of files that run as their owner, who is the user.

### New means a program that had no such rights

The event is a `file_change` ([ADR 0017](0017-watching-files.md)), as nobody is seen doing it, with `privilege` added. Its `action` is
`create` when no file of this path had these rights, even if the file was there.

- The first time through, everything is known, in silence.
- **A copy of one that was there from the start is known**: the same content, owner and mode. A snapshot of the disk or a second copy of
  `sudo` gives nothing that was not there. A copy of one that was told is told: an intruder can leave several.
- A known one with another content is `modify`: an update, nearly always. Whether it is what its package installed is for
  `tracewarden verify` (TW-FIL-002).

## Consequences

- In a home, or a folder of `/srv`, it can take 4 hours to be found. It is there to be used later: that is late, not useless.
- One put there and removed between two looks is not seen.
- A program with a flaw that already has these rights is not new.
- What was there before Tracewarden is taken as normal. `find / -xdev -perm -4000 2>/dev/null` lists it, and the sheet says how to
  read it.
- Setuid to the account of a person is not told.

## Alternatives considered

- **Being told by the kernel of each `chmod`** (`fanotify` on a whole file system): at once, and with nothing to go through. It refuses the
  volumes of Btrfs, which is what Fedora installs, and takes `CAP_SYS_ADMIN` for each disk plugged later.
- **eBPF on `chmod` and `setxattr`**: at once, on any file system, and with who did it. P2 brings it, and this stays, for what was done
  while nobody watched.
- **Only the usual folders**: an intruder picks another.
- **Comparing with the packages**: TW-FIL-002 does, on demand. A file that no package installed is not in their list.
