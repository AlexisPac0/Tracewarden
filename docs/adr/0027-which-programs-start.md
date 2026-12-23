# 0027. Seeing which programs start

- Status: Accepted
- Date: 2026-12-23

## Context

So far, `tw-sensor` looks at what stays: files, ports, devices. Most attacks are a program that starts, does its work and ends, often in less
than a second. To see it (TW-EXE-001), and what led to it, the kernel has to say so at each start.

## Decision

### Two small eBPF programs

They run in the kernel at `sched_process_fork` and `sched_process_exec`, and change nothing. For each start they give:

- **where the program really is**, going up from its file to the root. Not what was typed, which can be a link or a lie, and not
  `/proc/PID/exe`, which is gone when the program is;
- its first 4 KiB of arguments, the script if an interpreter runs one, the user;
- **what the process ran before**, and as whom: a process is a copy of its parent until it starts something. The kernel keeps it from fork to
  start, so nothing has to be guessed from the parent, which can be gone;
- **whether it gained root** (TW-EXE-002): it now runs as root, and what it ran before was not root and could not become it. `sudo` and `su`
  can: they are root in one of their three users, or hold `CAP_SETUID` on the machine. A flaw of the kernel gives root without that,
  whatever the flaw is;
- **whether it is in no folder**: a file that was only ever in memory (TW-EXE-011);
- **who is at the other end**, when its input or its output is a network connection (TW-EXE-004).

They only state facts. What is suspicious is said by rules, in `tw-core`.

### Written in C

[ADR 0001](0001-rust-and-aya.md) wants eBPF in Rust, and keeps C for what Aya does not support well. This is it: these programs read the
structures of the kernel, which move from one version to the next. `clang` writes in the object which field is meant, and the loader puts its
place in the running kernel (CO-RE). Rust has nothing for this yet. It would also take a nightly compiler and `bpf-linker` on each
machine that builds Tracewarden, instead of `clang`.

The kernel refuses a program that could read or write out of bounds, so C is not the risk here that it is elsewhere. All that reads what they
say is in Rust, without `unsafe`, with Aya to load them.

### Four copies

The kernel skips a program on a processor that is already in the middle of it. On kernel 7.0 another process can take the processor in that
middle, and its own start is then not told: about 20 in a burst of 500, in a slow virtual machine. So each program is attached four times. The first
that is free tells the start, and the others see that it was told. Three bursts in a row were then told whole.

### What repeats is told once every 10 minutes

A build starts the same compiler ten thousand times. The journal has a limited size, and noise would push out what matters: an attacker could
make some on purpose. So the same program, started by the same one, as the same user, is told once every 10 minutes. Outside of the folders of
the system, the arguments count too. Root gained, no file, or a connection as input are told every time.

### Rights

Loading takes `CAP_BPF` and `CAP_PERFMON`. `tw-sensor` loads before anything else, then gives both up for good, as it does with
`CAP_SYS_ADMIN` ([ADR 0022](0022-who-reads-secrets.md)).

## Consequences

- `clang` is needed to build. It is in every distribution.
- Kernel 5.8 or later, with BTF: Fedora, Debian 11, Ubuntu 20.10 and later. Elsewhere the sensor says so in its log and does the rest. So does it when
  the kernel is locked in `confidentiality` mode, where nobody may read its memory. The `integrity` mode, of Secure Boot, allows it.
- `cargo xtask vm-test` runs real starts in a virtual machine. CI does it on its own machine, thrown away afterwards.
- One start costs a few microseconds, and 6 KiB for the time it takes to be read. If more than 700 wait, the next ones are lost: this is
  counted and written in the log.

## Not seen

- What a program does once started, and code loaded into one that already runs.
- An attacker who is already root can unload our programs. The heartbeat of the sensor then stops with it.
- Inside a container, the path is the one the container sees.
- Root gained by a program that was already running when the sensor started, if it had it before.
- A start for which the four copies are busy at once on the same processor.
- The memory of what each process was holds 65,536 of them. Whoever starts more to push one out leaves that many starts behind.

## Alternatives considered

- **The proc connector of netlink**: says that a process started, not what. One that ends at once is gone before it is looked at.
- **fanotify with `FAN_OPEN_EXEC`**: gives the file, not the arguments, nor what the process was. Each start would wait for us.
- **auditd**: one reader at a time, slow, and often off or taken.
- **An eBPF program at `execve`**: sees what was asked, before the kernel resolves it, and calls that fail.
