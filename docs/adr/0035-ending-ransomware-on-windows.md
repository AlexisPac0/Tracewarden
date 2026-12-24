# 0035. Ending ransomware on Windows

- Status: Accepted
- Date: 2026-12-24

## Context

On Linux, the program that encrypts files is paused, and a mistake is undone by one command ([ADR 0030](0030-pausing-ransomware.md)). On Windows the alert names it
([ADR 0034](0034-homes-of-windows.md)), and nothing stops it. Windows has no call to pause a process that is documented, and we do not write unsafe code
([ADR 0031](0031-windows.md)). It can only be ended, and what it had not saved is lost.

## Decision

### Ended, if the owner asked for it

```toml
[ransomware]
mode = "simulate"          # or "end", or "off"
```

As on Linux, a simulation does all of it but the last step, and `tracewarden pauses` shows what would have been done. The word is not `pause`, which is refused on Windows, as
`end` is on Linux: nobody should believe that it can be undone.

### Only who is certain

The alert may name the most likely program: the one that changed the most witnesses. That is enough to look for it, and not to end it. A program is ended only if the audit
records show that it changed itself at least two of the files that were found to be noise, under their name or under that name with something added (`photo.jpg.locked`). For the others, the event
keeps the name of the program and has no number.

A changed witness is always looked at, even when the limit on how many files are read is reached.

### `tw-act` checks, and holds the process meanwhile

`TracewardenAct` is a third service, which runs as Windows itself. It connects to `tw-core`, as on Linux, and only if nobody but Windows, administrators and the account of the
service `TracewardenCore` can write in the folder of the socket.

For each request, it starts one PowerShell, which opens the process and says what it is. While it is open, its number is not given to another. `tw-act` decides, in Rust, and answers `end` or
closes. The script then ends what it holds, and nothing else. It is never ended if:

| What | Why |
| --- | --- |
| it started after it was seen | it is another process, with the same number |
| it is in session 0, or its account is one of Windows | a service: other people live by it |
| it is ours, or one of twelve programs of `System32`, such as `winlogon.exe` | without it there is no session, or no Windows |
| 16 were ended in the last minute | something is wrong |

## What it costs

Measured on a machine of the CI: 0.2 s from the request to the end, 0.4 s the first time. `try.ps1` encrypts 300 files, one every 20 ms: the program is ended 3 s after it is started, and about 200 are
untouched. A fast ransomware does more in that time. This limits the damage; it does not replace a backup.

## What it does not stop

- **What it does not see**: the list of ADR 0034.
- **A program that changed fewer than two witnesses**, or a script that starts one program for each file: these records do not say who started whom.
- **One that runs as Windows**, or that got the rights of an administrator and stops Tracewarden first.
- **Code that hides in a program that is spared**, such as a service.

It can also be wrong: whoever edits two witnesses in a program, then encrypts them by hand within the minute under names such as `photo.jpg.locked`, has both programs named. This is what
the simulation is for.

## Not chosen

- **`NtSuspendProcess`**: it pauses, but is not documented, and needs unsafe code.
- **A PowerShell that waits all the time**: 0.1 s faster, for some 50 MB of memory that are never used.
- **`taskkill` or `Stop-Process`**: they take a number, which can be that of another process by then.
- **Ending the most likely program**: it could be an editor with a day of work in it.
- **Controlled folder access** does it better, as it refuses the write. It is off by default, and `tracewarden audit` says so.
