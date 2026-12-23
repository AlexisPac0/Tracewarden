# 0030. Pausing ransomware, simulated first

- Status: Accepted
- Date: 2026-12-23

## Context

TW-FIL-007 tells within a second that files are being encrypted ([ADR 0029](0029-files-turned-to-noise.md)), and the files go on being encrypted
until someone looks at the screen. Here a second is worth a hundred files, so this is the first alert that should do something.

It is also the first time that Tracewarden acts, as root, on the programs of its owner. A mistake must be easy to see, to undo, and rare.

It lands in steps: the format, `tw-act`, the decision in `tw-core`, then what is shown.

## Decision

### Paused, not killed

The process gets `SIGSTOP`. It keeps its memory, where the key may still be, and `kill -CONT` makes a mistake as if it had never been. Whoever
started it needs no right to do it. Nothing resumes by itself: a ransomware would go on.

### Simulated until the owner says otherwise

```toml
[ransomware]
mode = "simulate"          # or "pause", or "off"
```

A simulation does all of it but the signal: `tw-act` finds the process, checks it, and says what it would have done. So what is seen for two weeks
is what would happen. `mode = "pause"` is for later, by hand.

### Whom

Only TW-FIL-007 asks. For ten minutes after it fired for a user, `tw-core` asks for:

- **each process that turned two files to noise**: a program that does it itself;
- **the parent of two such processes**: a script that starts `openssl` for each file, which is gone by the time we know.

### Who is never paused

`tw-act` checks, just before, whatever `tw-core` says:

1. **What is not in a session of a user** (outside `user.slice`): a service of the system. A web server that encrypts is left for later.
2. **What keeps a session alive**: `systemd` itself, and Tracewarden.
3. **A process younger than the file** it is said to have written: the number was given to another one.

And for a parent, which wrote nothing itself, also the desktop: what is in `session.slice`, what draws on the screen (it holds
`/dev/dri/card*`), and what opened the session (`login`, `sshd`, `sudo` and their like). A frozen screen would leave nobody to undo the mistake. A process that wrote
the noise itself has no such excuse: otherwise, opening the screen would be a way out.

At most 16 are paused in a minute.

### Two processes, and one direction

`tw-act` runs as root, and **connects** to `tw-core`, as `tw-sensor` does: it opens nothing that others could speak to. It obeys only if the
socket is held by the user who owns its folder, and that folder is closed to others. [ADR 0002](0002-three-process-privilege-separation.md) said that requests would be signed. The kernel says who is at the other end, and
a key that `tw-core` can read would not say more.

It knows one request: *look at this process, and pause it or say that you would*. It has two rights: `CAP_KILL`, and `CAP_SYS_PTRACE` to see which program a
process runs. The process is held by a `pidfd` before it is checked, so that the signal cannot go to another one.

### What is shown

Each is a record in the journal, an alert `pause` for TW-RSP-005: `high` when something was paused, since someone has to decide what comes next, and
`info` in a simulation. `tracewarden pauses` lists them, with those spared and why, and the commands to resume or to end each.

## Consequences

- A user who encrypts a folder by hand, in `pause` mode, sees their terminal freeze. The notification says why and how to go on. `[encryption] allow` avoids it.
- **`tw-core`, taken over, can pause programs of the users**, 16 a minute, and nothing else: not the system, not Tracewarden, not the
  desktop unless it says that the desktop wrote the noise. It could also have been silent, which is worse.
- Another program of the same user can resume what was paused. If it goes on, it is seen again only as a new process.
- A script that starts a shell, which starts `openssl`, is not found: the shell is gone too. Such a pause fails, and says so.
- Files are still lost: five, and those being written at that moment.

## Alternatives considered

- **Killing**: safer against a program that resumes itself, but a mistake costs unsaved work, and the key is gone.
- **Freezing the control group** of the application: catches its children too, but in a terminal it freezes everything there.
- **Refusing the write** with `fanotify` or eBPF LSM: the right answer in the end (TW-RSP-012). Every write would wait for us, so it takes more trust.
- **`tw-sensor` sends the signal**: one process less, but the one that reads everything would also act on everything.
