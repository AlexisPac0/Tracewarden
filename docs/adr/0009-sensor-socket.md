# 0009. Sensor socket between tw-sensor and tw-core

- Status: Accepted
- Date: 2026-12-06

## Context

[ADR 0002](0002-three-process-privilege-separation.md) splits the agent into a privileged
`tw-sensor` and an unprivileged `tw-core` linked by a Unix socket, and asks for a versioned
protocol. [ADR 0007](0007-event-schema-implementation-and-bus.md) requires that socket to cap the
size of a frame before decoding it, and defers the choice of an async runtime to this point. The
socket is trust boundary 2 of the [threat model](../THREAT_MODEL.md): `tw-core` must treat every
byte as hostile, and only the sensor may connect. TW-SELF-001 builds that path end to end, with a
synthetic heartbeat as the only source, so it can be tested without root.

## Decision

### Wire format (`tw_schema::framing`)

- On connecting, the sensor sends an 8-byte preamble, `TWSENSR` followed by the protocol version
  byte `1`. Anything else is refused. It versions the protocol and turns away clients that
  connect by mistake.
- Then one frame per event: a `u32` length, little-endian like the journal, followed by that many
  bytes of `tw.event/1` JSON. The length must be between 1 and `tw_schema::MAX_EVENT_JSON_BYTES`
  (512 KiB). It is checked **before** any buffer is allocated or any payload byte is read.
- The format lives in `tw-schema`, which both processes already depend on, so writer and reader
  cannot drift apart and no crate is added. Decoding runs only in `tw-core`.
- In `tw-core`, a bad preamble, a length of zero or above the maximum, a frame cut short, invalid
  JSON or an event that fails validation (wrong schema version included) closes the connection.
  Each case has its own counter and is logged as a warning. The sensor reconnects, so one bad
  frame costs one connection, never the process.

### Threads, not an async runtime

`tw-core` serves the socket with standard threads: one accept thread, and one thread per allowed
connection, at most 4 at a time. A peer is checked right after `accept`, so a refused peer never
gets a thread. There is one sensor, perhaps a few later, and the work is blocking I/O feeding a
bus that never blocks; the bus and the storage are already threads (ADR 0007). tokio would add
about fifteen crates and a second concurrency model for no gain at this scale. To shut down,
`accept` polls every 100 ms, so it notices the stop flag, and open connections are closed with
`shutdown(2)`, which ends their blocking reads. The local API for the CLI may still choose a
runtime in its own ADR.

### Peer credentials with nix

On every connection, `tw-core` reads the peer's credentials with `SO_PEERCRED` and refuses any uid
but the one allowed in its configuration (default 0, since the sensor runs as root). The kernel
records the credentials at `connect(2)`, so a client cannot forge them.

`std::os::unix::net::UnixStream::peer_cred` is still unstable in Rust 1.85: it fails with
`E0658 … peer_credentials_unix_socket`. `unsafe` is forbidden in `tw-core`, so a raw `libc`
`getsockopt` is out. We use `nix::sys::socket::getsockopt` with `PeerCredentials` (0.30, MSRV
1.69, features `socket` and `user` only), which returns the kernel's `struct ucred` as plain
integers; `nix` also gives `geteuid` and, in the sensor, a non-blocking `recv`. RUSTSEC-2021-0119
affects only `nix` before 0.23.

rustix was the first choice, being already in the tree through `tempfile`, but its
`socket_peercred` (1.1.6, the latest) reads the kernel's answer into a `UCred` whose pid is a
`NonZero` type. The kernel reports pid 0 when the peer's process is not visible in the reader's
pid namespace, for example with `tw-core` under systemd's `PrivatePIDs=` or in a container: the
call would then create an invalid value, undefined behaviour on a path a peer can trigger.

### Socket file and permissions

- The socket defaults to `/run/tracewarden/sensor.sock` and is configurable. If its directory
  is missing, `tw-core` creates it with mode 0750. An existing directory must be a real
  directory (not a link), owned by `tw-core`'s user, with no write access for its group and no
  access for others (0750 or tighter); otherwise `tw-core` refuses to start. It never changes
  an existing directory's mode: a wrong path such as `/tmp/sensor.sock` must not let a root
  process loosen or lock down a system directory. Under systemd, `RuntimeDirectory=` with
  `RuntimeDirectoryMode=0750` creates it.
- Before binding, an existing path is checked: anything but a socket is refused, a socket that
  accepts a connection means another `tw-core` is running and is refused too, and a stale socket
  is removed.
- After `bind` the socket is set to 0660. Between `bind` and `chmod` it briefly has the
  umask's mode; the 0750 directory and the uid check still guard it then. The socket file is
  removed on a clean shutdown, only if it is still the one this instance bound (same device and
  inode).
- A peer that connects but sends no preamble within 5 seconds is disconnected, so it cannot
  hold one of the 4 connection slots.

### Sensor client: bounded and reconnecting

- Sources hand events to a queue bounded in events (`sync_channel`, 1024 by default) and in
  bytes (8 MiB by default), with `try_send`; a full queue drops the event and counts it. The
  byte bound matters: 1024 events of up to 512 KiB each would otherwise allow 512 MiB in the
  root process. A single thread writes to the socket. When `tw-core` is slow, the socket buffer
  fills, then the queue, then events are dropped: memory never grows.
- Reconnection backs off from 100 ms, doubling up to 5 s, and resets after a successful connect.
  An event being written when the connection breaks is kept and written first on the next
  connection, so a clean `tw-core` restart loses nothing and keeps the order. This never
  duplicates an event: `tw-core` publishes only whole frames, and a write that failed did not
  hand it the whole frame. The frame is resent once; if that write fails too, it is counted as
  lost, so a frame `tw-core` keeps refusing cannot block the queue. While idle, the writer checks
  every 100 ms, with a non-blocking `recv`, whether `tw-core` closed the connection.
- `tw-sensor` takes command-line flags only (`--socket`, `--heartbeat-secs`): the root process
  parses no file.

### Heartbeat: a temporary event

The only source in this task is a heartbeat, sent every few seconds, so the whole path runs
without root. `tw.event/1` has only `process` and `file` targets, so the heartbeat is a process
event about the sensor itself: `source = "tw-sensor.heartbeat"`, `action = "heartbeat"`, the
sensor as actor and target, and `argv = [exe, "heartbeat", "<counter>"]`.

**This is a stopgap.** Rules must ignore every `source` starting with `tw-sensor.`, so a
heartbeat is never mistaken for a real exec. A proper "agent" target belongs to `tw.event/2`,
which TW-SELF-005 needs anyway.

### Configuration of tw-core

`tw-core` reads a strict TOML file given with `--config PATH`; a missing file means defaults, and
an unknown key is an error. This task introduces `[sensor] socket` and `allowed_uid`, and
`[journal] dir`. `toml` 1.2 and the crates it brings need Rust 1.85, exactly our minimum. The file is trusted: root writes it.

### Logs

`tw-core` logs to stderr, which journald collects under systemd, through `tracing-subscriber`'s
fmt layer (0.3.20 or later, which fixes RUSTSEC-2025-0055, default features off, no ANSI
colours). Logged fields can hold attacker-controlled text (paths, argv), so the field formatter
escapes every control character, newlines and terminal escape codes included, and quotes any
value that holds a space, an `=` or a quote, logfmt style. One log entry is always one line, a
value cannot pass for another field, and raw escape codes never reach a terminal. Tests prove
all three.

`tw-sensor` logs the same way, with the fmt layer's default fields: it only logs its own values
(paths from its flags, counters, system errors), never text received from elsewhere.

### Start and shutdown

`tw-core` starts the listener before it opens the journal: a second instance started with the
same configuration fails on the socket, before it can touch a journal the first one is writing.
Events that arrive before the storage thread runs wait in its bus queue.

On SIGTERM or SIGINT, handled with `signal-hook`:
1. the listener stops listening: it removes the socket file and closes the listening socket, so
   a sensor that reconnects at once fails and backs off instead of reaching a backlog nobody
   will accept from;
2. it closes every connection. Frames the sensor already wrote stay readable on Linux: each
   connection reads and publishes them, within `DRAIN_DEADLINE` (1 s) with the usual frame
   checks, then its thread is joined, since it holds a copy of the bus. A connection still being
   read at the deadline is cut, logged and counted (`cut_at_shutdown`), so a stuck or hostile
   peer cannot delay shutdown or the final journal sync;
3. with the last bus handle gone, the storage thread drains its queue, syncs and stops.

Together with the sensor's resend, a clean restart of `tw-core` loses no event: every event the
sensor enqueued reaches the journal exactly once, in order, unless the queue was full (dropped
and counted) or the drain deadline cut a connection (counted).

A **crash** of `tw-core` is different: frames in its socket buffer, which the sensor counted as
sent, are gone with the process. Acknowledgements would close that gap: the sensor would keep
each event until `tw-core` confirms it was journaled, and resend the unconfirmed ones after a
reconnect, with an event id or sequence number so `tw-core` can drop repeats. That needs a
second protocol version, traffic in both directions and a bounded replay buffer in the sensor;
it is left to a later ADR, when real sensors make the volume worth it.

If the storage thread stops on its own (a poisoned journal), `tw-core` shuts down the same way and
exits with an error. Two instances with different sockets but the same journal directory are not
detected yet; a lock on the journal directory is left to a later task.

## Consequences

- One event travels from the sensor to the journal, and the whole path is tested in a temporary
  directory without privileges, including the real `tw-core` binary stopped by SIGTERM.
- New dependencies, none with an open RustSec advisory: in both binaries `signal-hook` (with
  `signal-hook-registry` and `errno`), `nix` (with `memoffset`; `bitflags`, `cfg-if` and `libc`
  were already there) and `tracing-subscriber` (with `sharded-slab`, `thread_local`,
  `once_cell` and `lazy_static`); in `tw-core` only, `toml` (with `toml_parser`, `winnow`,
  `serde_spanned` and `toml_datetime`).
- The protocol is versioned by the preamble; a change of frame layout bumps its version byte.
- Heartbeats are stored like any event until `tw.event/2`; every rule must exclude `tw-sensor.*`.
- Thread per connection is fine for a handful of sensors, not for many clients: the CLI API
  decides separately.

## Alternatives considered

- **tokio for the listener:** scales to many clients, but brings a runtime and many crates for
  one connection, and a second concurrency model next to the thread-based bus and storage.
- **rustix for credentials:** already in the tree, but unsound on pid 0 (see above). **Raw
  `libc`:** needs `unsafe`, forbidden in `tw-core`. **`SO_PASSCRED` and `SCM_CREDENTIALS` per
  message:** more complex, and needs nothing `SO_PEERCRED` cannot do for a single trusted peer.
- **Length-prefixed frames without a preamble:** no way to version the protocol or reject a
  stray client early.
- **Newline-delimited JSON:** a reader must buffer up to the newline before knowing the size, the
  very problem ADR 0007 raised.
- **Unbounded sensor buffer:** a stalled `tw-core` would make the root process grow without limit.
- **Acknowledgements now:** they also cover a `tw-core` crash, but change the protocol and add a
  replay buffer for a heartbeat-only sensor; the drain and the resend make a clean restart
  lossless without them (see "Start and shutdown").
- **Resending a failed frame without limit:** one frame `tw-core` keeps refusing would block every
  event behind it.
- **A hand-written log formatter:** fewer crates, but log code in a security tool should not be
  reinvented; `tracing-subscriber` is the maintained standard, and our field formatter only adds
  escaping.
- **Flags for `tw-core` too:** simpler now, but the architecture already fixes TOML, and every
  later task needs the file.
