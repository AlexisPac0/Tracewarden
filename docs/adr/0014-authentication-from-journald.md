# 0014. Reading authentication attempts from journald

- Status: Accepted
- Date: 2026-12-22

## Context

TW-IDN-001 (brute force) and TW-IDN-002 (a login after failures) need every attempt to log in
with `sshd`, `sudo`, `su` and `login`. These programs report attempts to journald. Reading the
system journal needs privileges; understanding a message means parsing text an attacker partly
wrote. [ADR 0002](0002-three-process-privilege-separation.md) keeps those two apart, and
[ADR 0011](0011-event-schema-v2.md) defines what travels between them: log events that hold a
record unread, and the authentication events `tw-core` builds from them.

It lands in two changes: the parser first, then the journald source in `tw-sensor`.

## Decision

### The source, in `tw-sensor`

- **`journalctl` as a child process**, not `libsystemd` and not the journal files. Its output
  format is documented and stable. Linking `libsystemd` would bring C code and `unsafe` into the
  privileged process, and reading the files means parsing a complex binary format there.
- `tw-sensor` runs `/usr/bin/journalctl`, by its full path and with an empty environment:
  `--follow --output=json`, restricted to `_TRANSPORT=syslog` and to the `_EXE` of the programs
  below. journald does the filtering, so nothing else on the machine reaches Tracewarden, and
  **`tw-core` never reads its own alerts back**, which would loop (ADR 0013). Not `--system`: with
  a journal on disk, journald keeps what a user's `sudo` logs in that user's file.
- **One record is one line.** `tw-sensor` reads lines of a bounded length and frames each as a log
  event. It decodes a single field, `__CURSOR`, into a typed struct, to know where to resume.
- **Nothing is dropped.** Other sources drop events when the queue to `tw-core` is full. This one
  waits: the journal keeps the records better than memory would. It takes at most a quarter of
  the queue, so a flood of attempts leaves room for the others.
- **The cursor** of the last record written to `tw-core` is kept in
  `/var/lib/tracewarden-sensor` (0700, root), written to a temporary file and renamed. After a
  restart, reading resumes there, so what happened meanwhile is still seen. After a crash, the
  last second may be read twice. The first run starts at the end of the journal, and writes that
  place down at once.
- **Not in `/var/lib/tracewarden`**, which belongs to the unprivileged `tw-core`: it could swap a
  directory for a link, and have root write anywhere. For the same reason `tw-sensor` refuses to
  start if anyone else can change its directory or one above it.
- If `journalctl` stops, it is started again from the cursor, after 1 s to 30 s.

Three behaviours of `journalctl` had to be worked around, found in its source or with a real
journald:

- **`--after-cursor` can skip an attempt.** As systemd 249 to 255 were released, it skips
  the first record found even when that is not the one at the cursor, which happens with a filter.
  256 fixed it, and some distributions fixed theirs. `--cursor` includes the record at the cursor, and `tw-sensor` ignores it.
- **A cursor past the end silences it.** journald places a cursor it does not know by its time. If
  the journal was lost and the clock stepped back, as on a small board without a battery that
  reboots, `--follow` shows nothing until the clock catches up. So `tw-sensor` first asks for one
  record from the cursor on. If there is none, it reads the journal from its start.
- **`-- Boot … --` lines** come between JSON records, unless `--quiet` is given.

### JSON is decoded into typed structs, never into `Value`

journalctl's JSON is decoded into typed structs, never into `serde_json::Value`, and serde_json's
`raw_value` feature stays off (`cargo deny` refuses it: RUSTSEC-2026-0650). A typed struct keeps
only the fields it names, and skips the rest without recursion. A field that is not printable text
comes as an array of bytes, one longer than 4 KiB as `null`, and a repeated one as an array of
values: the first is read, the others refuse the record.

### Who is believed

The text of a message proves nothing: anyone can log any text. Three fields that journald sets
itself decide, and `tw-core` checks them again, whatever `tw-sensor` asked for:

- **`_EXE`** is one of a fixed list: `sshd` and the `sshd-session` and `sshd-auth` split from it
  since OpenSSH 9.8, where each distribution puts them; `sudo`; `su`; `login`.
- **`_TRANSPORT` is `syslog`.** A user can run `systemd-cat sudo -p "pam_unix(sudo:auth): …"`: the
  output of the real `sudo` then goes to journald, under its real `_EXE`, with text the user
  chose. These programs report attempts through syslog(3) only.
- **`_UID` is 0 for `sshd` and `login`.** A user can run their own `sshd` on a high port and log
  in to it at will. `sudo` and `su` are setuid and log under the uid of their user.

Times come from `__REALTIME_TIMESTAMP`, journald's own clock, never from the message.

### What is read

| Program | Message | Gives |
| --- | --- | --- |
| `sshd` | `Failed <method> for [invalid user ]<user> from <ip> port <port> ssh2` | a failure |
| `sshd` | `error: PAM: <reason> for [illegal user ]<user> from <host>` | a failure, unless told twice |
| `sshd` | `Accepted <method> for <user> from …` | a success |
| `sudo`, `su`, `login` | `pam_unix(<service>:auth): authentication failure; … rhost=… user=…` | a failure |
| `sudo`, `su`, `login` | `pam_unix(<service>:auth): <n> more authentication failures; …` | `n` failures, at most 16 |

**A password asked by PAM** (`keyboard-interactive`) is told of in two ways. For an account that exists,
`sshd` only writes `Failed …` from the third failure of a connection on: an attacker who tries twice
and reconnects would never be seen. It writes the `error: PAM:` line each time, except when a PAM
module had something to say. Both are read, and a `Failed` line that follows a PAM line of the same
process is the same attempt. With `UseDNS yes`, that line names the host: the attempt has no source.

Everything else is ignored and counted. In particular:

- `Failed none`: every client starts by asking which methods are allowed. `Accepted none` is
  read: it is an account without a password.
- `pam_unix(sshd:auth)`: `sshd` reports the same attempts itself; reading both would count each
  twice.
- `Partial` (a right password, then a second factor to come): neither a success nor a failure.
- `sudo`'s own summary (`3 incorrect password attempts`). `sudo` keeps `pam_unix` silent after the
  first wrong password of a run, so **a run of `sudo` counts as one failure**, whether one or three
  passwords were wrong. TW-IDN-012 takes that into account.
- Sessions opened by `sudo`, `su` or `login`: `sudo` opens one without asking for a password.

### Finding the source when the attacker writes part of the line

A username can hold ` from 6.6.6.6 port 1 ssh2`, before the real address. So can the ID of a
certificate the attacker signed for themselves, which `sshd` logs after it. For a method without
details the message must end right after `ssh2`, so the last address is the real one. When
details follow, and more than one place reads as an address, the attempt is kept **without a
source**: it still counts, and an attacker can neither hide it nor put it on someone else.

The username is kept as `sshd` logs it, with control and non-ASCII characters encoded.

### Regular expressions

None. Each format is read with a few exact separators, whose position is the security argument
above; an expression would hide it.

## Consequences

- Attempts are seen within a second or so of being logged, and those made while Tracewarden was
  stopped are read when it starts. All of them are kept, but rules only count events less than an
  hour old (ADR 0012): after a longer stop, the older attempts raise no alert.
- **Not seen:** attempts of programs outside the list (graphical logins, FTP, a `sshd` in
  `/usr/local`), machines without journald, `sudo` on systems that do not use `pam_unix`, and
  `sshd` with `LogLevel` below `INFO`. `sshd` itself does not log the first failures with a key
  for an account that exists.
- **A local user can still make up failures of `sudo` and `su`**: inside a user namespace they can
  mount their own program over `/usr/bin/sudo`, and journald reports that path. They can raise
  false alerts, not hide true ones, and the uid in the event is theirs. The same goes for root in
  a container that can write to the host's journal.
- A program that exits right after it logs can be gone before journald reads its `_EXE`: that record
  is not believed, nor even forwarded. The programs read here wait after a failure, or stay for
  the session.
- Raw records are in Tracewarden's journal, so a password typed as a username is too, as it
  already is in journald's.

## Alternatives considered

- **`libsystemd` (`sd-journal`)**: no child process, but C and `unsafe` in the privileged
  process.
- **Tailing `/var/log/auth.log`**: not on systems that only use journald, and text files carry no
  proof of who wrote a line.
- **A PAM module of our own**: sees every attempt, including the password. A bug in it locks
  everyone out, and Tracewarden would hold secrets it has no use for.
- **Audit records (`USER_AUTH`)**: well structured and hard to forge, but the audit subsystem has
  one reader and is often off or taken by `auditd`. Worth another look with eBPF in P2.
- **Parsing in `tw-sensor`**: one process less to cross, and an attacker's text parsed as root.
