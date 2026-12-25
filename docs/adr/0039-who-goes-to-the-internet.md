# 0039. Knowing which programs go to the Internet

- Status: Accepted
- Date: 2026-12-25

## Context

[ADR 0024](0024-who-waits-on-a-port.md) tells which programs wait for others. Most backdoors do not wait: they call their owner, since a box or a firewall stops who comes in and not
who goes out. So do the scripts that steal passwords.

Nearly every program goes out, so telling all of them would tell nothing.

## Decision

### The kernel says who asks for a connection

One more of our small programs ([ADR 0027](0027-which-programs-start.md)) runs where the kernel changes the state of a TCP connection, `inet_sock_set_state`. When it becomes `SYN_SENT`, the process that asks is the one that
runs, and nothing was sent yet. It gives the process, its program, its user, and the address and port of the other machine. This machine itself is left out at once.

The same process and address are told once an hour, from a list in the kernel of 8,192. Otherwise it reads two numbers and leaves.

### What an interpreter runs is the program

`/usr/bin/python3` goes to the Internet every day, for good reasons. So the event has `target.program`: the script, when the program is Python, Node.js, Perl, Ruby, PHP, Lua, Java or a shell, and otherwise the
program itself. It comes from the arguments that the kernel gave when it started. For what started before the sensor, from `/proc`, where a process can lie.

### New means never seen going out

`target.new` is set when this program was never seen going to the Internet, or never to a private address. `tw-sensor` keeps the list, 2000 at most, with the same code as for ports. An update does not make a program new: versions
in a path do not count, nor what `mktemp`, an AppImage, `go run` or `uv` make by chance or from a hash. This now holds for ports too.

There is no silent first run, as nobody can say who went out before.

### Rules about places, not about addresses

- **TW-NET-004, high**: a shell or `awk` that is connected itself, each time.
- **TW-NET-018, medium**: a new program in a cache, in settings or in a temporary folder.
- **TW-NET-020, medium**: `ncat`, `socat` and their like, when new.
- **TW-NET-019, low**: a new program under `~/.local` or among downloads. Low has no notification: most are honest, and it is there to be found when something else is wrong.

Everything else is in the journal and raises nothing. Private addresses are left out of all four: a script that waits for a database in a container would set them off all day.

`*` in the path of a rule now stands for any user of Linux too, as it does on Windows: `/home/*/.config`.

### What you visit is not kept

An event has an address, so a journal with all of them would be the history of a browser. It gets one an hour for each program at most, and stays on the machine.

## Consequences

- **A program that is known is not told**, whatever it sends. Whoever replaces its file passes for it.
- A script that is reached through a link is told where the link is.
- On kernels where our program cannot be loaded, the sensor says so in its log and does the rest.
- If more than 6,000 connections wait to be read, the next ones are lost: this is counted and written in the log.

## Measured

On Fedora 45, with the tools of a developer from nothing, in one minute: git, pip, pipx, npm, npx, nvm, uvx, `go run`, rustup and `cargo install`, Firefox, a browser of Playwright, an AppImage and dnf.

- About twenty programs were told, and 5 alerts raised, once each: `go run` twice (from `/tmp`, then from its cache), the installer of rustup, the browser of Playwright, and a tool of pipx, the last one low.
- A shell on `/dev/tcp`, `gawk`, `ncat`, a script in `~/.config` and a copy of `curl` in `~/.cache` each raised theirs.
- `tw-sensor` used less than one second of processor, for all its sources.

## Not seen

- **UDP**: QUIC, and tunnels through DNS. A program that only asks for a name uses it as well, so it would need more to tell them apart.
- **A program that uses another**: `curl` in a script, a browser that is told where to go.
- **Code without a file**, `python3 -c` or `node -e`: the interpreter is told. A reverse shell made this way ends with a shell, which TW-EXE-004 sees.
- **A shell or a tool that reaches a private address.** TW-EXE-004 sees the usual ones all the same.
- A script in a project of its user, in plain sight.

## Alternatives considered

- **Looking at `/proc/net/tcp` every 2 seconds**, as for ports: a thief is done in less.
- **`connect` itself, as the system call**: seen before the kernel reads the address, which the program can change meanwhile, and tells calls that fail.
- **Asking the user for each program**, as OpenSnitch does: it does it well, and people end up saying yes.
- **Lists of bad addresses**: they need the network, which Tracewarden does not use by itself, and are old by the time they are published. They come with the domain INT.
- **Regular calls, as those of a backdoor that asks for orders**: mail, chat and updates do the same. Later, with a baseline (TW-ENG).
