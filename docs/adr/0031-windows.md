# 0031. Windows: the same core, its own eyes

- Status: Accepted
- Date: 2026-12-24

## Context

Tracewarden was written for Linux, with Windows planned from the start ([ADR 0002](0002-three-process-privilege-separation.md)). Most of the
code never talks to the system: events, rules, the engine, the journal, the alerts, the sheets. The rest leans on what Windows does not have:
owners and modes, `SO_PEERCRED`, signals, `/proc`, fanotify, eBPF.

## Decision

### One place for what differs

`tw-os` holds it: local sockets, where things are, who may open a file, who runs a program, being asked to stop. The other crates ask it, and a file
that has nothing in common between the systems is split in two next to its module (`socket/linux.rs`, `socket/windows.rs`). No `#[cfg]` in the
middle of a decision.

### No unsafe code, so a few tools of Windows

Calling Windows takes unsafe code, which the workspace forbids outside the programs of the kernel. So we use libraries whose job it is, and for access
lists `icacls` and `whoami`, which come with Windows: a few times when a program starts, by their full path. Their output is read in the form that is
the same in every language: SIDs and SDDL, never names.

### Access lists instead of modes

Linux says who may open a file with an owner and a mode. Windows has a list, that a new file inherits from its folder.

| What | Who may |
| --- | --- |
| The journal and the state | Windows, the administrators, the account of `tw-core` |
| The rules, and every folder above them | written by administrators only |
| The folder of a socket | changed by administrators and `tw-core` only |
| A socket | also whoever the installation chose, by the right to write to it |

They are checked at the start, as modes are on Linux, and what cannot be read is refused.

### Sockets: the list decides, not the peer

Windows has Unix sockets since 2018, so the protocol stays the same. But it does not say who connects. It does something else: nobody connects without
the right to write to the file of the socket. That was tested on Windows Server 2025 with a second account: refused with no right or with the
right to read, let in with the right to write. An administrator goes through, as root does on Linux.

So each socket has a folder of its own, and its list is the answer to "who may connect". The uid and the group of the configuration are not used there.

They also behave differently, and our programs count on what Linux does: closing a connection ends the read that waits, and what had arrived can still be
read. `tw-os` gives them that.

### Users are numbers

Events and rules name a user by a number. On Windows it is taken from the SID: 0 for Windows itself, which may do everything as root does; the last part for
an account, which is 1000 or more for people there too; 19, 20 or 80 for those of services.

## What it costs

- `icacls` takes about 30 ms, for each folder checked at the start.
- A socket is looked at up to 25 times a second when nothing comes.
- `tw-core` cannot say which process is the sensor: status shows 0.

## Not chosen

- **A crate with the unsafe calls**: it would be faster, and could say who connects. It would also be the first code of ours, with all the rights, that the
  compiler does not check. It can come later without changing the rest.
- **Named pipes**: the usual way on Windows, with a list of their own, but another protocol to write and to test.
- **TCP on 127.0.0.1**: any program of any user could connect.
- **WSL**: it does not see the Windows around it.
