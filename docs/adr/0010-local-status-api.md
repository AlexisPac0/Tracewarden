# 0010. Local status API between tw-core and its interfaces

- Status: Accepted
- Date: 2026-12-06

## Context

[ADR 0002](0002-three-process-privilege-separation.md) says interfaces only talk to `tw-core`, over
a Unix socket restricted to the `tracewarden` group: trust boundary 4 of the
[threat model](../THREAT_MODEL.md). TW-UI-001 brings the first request, `tracewarden status`. It
reports `tw-core`'s version and uptime, the sensor connection, the bus and listener counters, and
the journal's head and last open. The request changes nothing. Requests that change something,
remote access and the web dashboard are out of scope.

## Decision

### One framed request, one framed response

- The API has its own socket, `/run/tracewarden/api.sock` by default (`[api] socket`), next to
  the sensor socket and under the same directory rules ([ADR 0009](0009-sensor-socket.md)).
- A connection carries exactly one exchange:
  1. the client sends the 8-byte preamble `TWLOCAL` followed by the protocol version byte `1`;
  2. the client sends one request frame: a `u32` length, little-endian, then JSON;
  3. `tw-core` sends one response frame in the same form, then closes.
- The length is checked before anything is allocated: at most 4 KiB for a request, which
  `tw-core` checks, and 64 KiB for a response, which the client checks. The check is
  `tw_schema::framing`'s, so the sensor socket and the API share one implementation.
- `tw-core` decodes requests strictly: `{"request":"status"}` is a tagged enum with unknown
  fields refused. A bad preamble, an empty, oversized or truncated frame, invalid JSON or an
  unknown request closes the connection without an answer, and each case has its own counter
  and a warning.
- Responses are `{"status":{...}}` or `{"error":"..."}`. The client accepts fields it does not
  know, so an older CLI still works with a newer `tw-core`; a change that breaks it bumps the
  version byte.
- `tw-core` serves at most 8 connections at once, one thread each, and gives each one 2 seconds
  in total, so a stuck client cannot hold a thread.
- The types and the framing live in a new crate, `tw-api`, which depends only on `tw-schema`,
  serde, serde_json and thiserror. `tw-core` and the CLI both use it, and the CLI does not link
  the daemon.

### Who may ask: root and the configured group

Two independent checks:

1. **The kernel.** The socket is mode 0660, owned by `tw-core`'s user and by the group set in
   `[api] group` (default `tracewarden`). Its directory is 0750. Only root, `tw-core`'s user and
   processes that hold the group at that moment can connect.
2. **`tw-core`.** After `accept`, it reads the peer's credentials with `SO_PEERCRED`. It accepts
   uid 0, a primary gid equal to the group, or a user listed as a member of the group in the
   group database (`getgrgid`, through nix). Anyone else is refused before a byte is read, and
   counted.

The database is not the peer's real set of groups. A user just removed from the group keeps it
in running sessions, and `newgrp` changes a process's groups without changing the database. In
the first case the database check refuses while the kernel would allow. In the second, the
primary gid check accepts. The kernel check still requires the process to actually hold the
group. The two checks together grant only what both allow. `SO_PEERGROUPS` would give the
groups the peer really held when it connected, and is the better long-term option. nix 0.30
does not offer it, and a raw `getsockopt` would need `unsafe`, which `tw-core` forbids. We
switch when a safe API exists.

Today every request is read-only. A request that changes something will need its own rule,
probably root only, decided in its own ADR.

### Availability before strictness

`tw-core` is a security daemon. An installation mistake on a read-only status socket must never
switch off detection and the journal. If the API cannot start, for example because the group
does not exist, the directory is wrong or the socket is in use, `tw-core` does three things:

- it logs the reason at error level;
- it writes the reason to `api.sock.disabled` next to the socket path;
- it runs without the API.

`tracewarden status` reads that file when it finds no socket, and says the API is disabled and
why. The file is removed at the next successful start and at shutdown. The sensor socket stays
strict, as in ADR 0009: without it, `tw-core` has nothing to do.

### Not gRPC, not HTTP, yet

There is one local request, from one CLI, over a Unix socket. gRPC (tonic and prost) or HTTP
(hyper) would bring an async runtime, tokio, and dozens of crates. That is a second concurrency
model next to the threads of ADR 0009, and a large parser surface in front of a socket that
local users can reach. The framing above reuses code that is already tested. HTTP will be
reconsidered for the web dashboard, behind a configuration flag, in its own ADR.

## Consequences

- `tracewarden status` works without root for members of the group, and its output is the same
  data in text or JSON.
- One more socket in `/run/tracewarden/`; the directory's group must be the API group for
  members to reach it (systemd: `RuntimeDirectory=` with `Group=tracewarden`).
- A wrong group leaves `tw-core` running without its API, with an error in the logs and a reason
  the CLI can show.
- New crate `tw-api`; no new external dependency.

## Alternatives considered

- **gRPC or HTTP:** see above.
- **Newline-delimited JSON:** the size is only known at the newline, the problem ADR 0007 and
  ADR 0009 avoid.
- **Several requests per connection:** nothing needs it yet; one exchange per connection keeps
  the state machine trivial and the deadline simple.
- **Strict response decoding in the CLI:** would break every older CLI whenever `tw-core` adds a
  field.
- **Refusing to start without the API:** safer against misconfiguration, but it trades
  detection for a status page. Rejected (see above).
- **Reading `/proc/<pid>/status` for the peer's groups:** the pid can be reused before it is
  read, and it is 0 for a peer outside our pid namespace.
- **Keeping the types in `tw-schema`:** that crate is the event contract; mixing in the API
  would make every API change look like a schema change.
