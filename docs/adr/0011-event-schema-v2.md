# 0011. Event schema `tw.event/2`: log and authentication events

- Status: Accepted
- Date: 2026-12-07

## Context

Phase P1 brings the first real detection: brute force on SSH, `sudo` and local login
(TW-IDN-001) and a successful login after failures (TW-IDN-002). Their input is journald. Two
constraints shape the events:

- **Log lines are attacker-controlled.** In `Failed password for invalid user X from …`, the
  attacker chooses `X`. Parsing stays out of privileged processes
  ([ADR 0002](0002-three-process-privilege-separation.md)), so `tw-sensor` forwards each
  journald record unread, and `tw-core` parses it into an authentication event.
- **Decoding is strict** ([ADR 0007](0007-event-schema-implementation-and-bus.md)): unknown
  fields and categories are refused. A new category changes what a reader accepts.

A forwarded record also has no actor the sensor could fill in: who wrote it is inside the
record, and the sensor does not read it. journald does not record a parent pid either, so the
actor of an authentication event has none.

## Decision

### A new version, not an extension of version 1

`SCHEMA_VERSION` becomes `tw.event/2`. Writers always write it. Readers accept `tw.event/1` and
`tw.event/2`, each with its own rules. Version 2 is version 1 plus what this record adds, so one
decoder covers both: a version 1 event is refused the `log` and `authentication` categories and
must have `actor.ppid`. Journals written before stay readable, and an older reader meeting a
version 2 event fails with a message naming the version, not with a confusing error about a
field.

Version 2 stays open during P1: P1 tasks may still add to it without a new version, as
[ADR 0017](0017-watching-files.md) adds `file_change`, [ADR 0018](0018-reading-web-server-logs.md)
`web_request` and [ADR 0020](0020-usb-devices.md) `device`, which have no actor either, and
[ADR 0022](0022-who-reads-secrets.md) says what secret a `file` holds. It is frozen
at the first release; any change after that is `tw.event/3`. Since 0.2.0, `tw.event/3` is the same with
three more secrets: `keyboard`, `screen` and `clipboard` ([ADR 0048](0048-who-watches-you.md)), the script that opened a file (`target.script`), and the SHA-256 of
the files that the owner approved (`seals`, [ADR 0049](0049-saying-that-something-is-normal.md)). Since 0.3.0, `tw.event/4` is the same with
four more: `ai_token`, `wallet`, `session` ([ADR 0055](0055-what-thieves-take-today.md)) and `decoy` ([ADR 0056](0056-false-secrets.md)),
what a program uses the processor for (`target.work`, [ADR 0058](0058-mining.md)),
what gave an interpreter its program (`target.input`, [ADR 0059](0059-pasted-commands.md)),
and which process an alert can stop (`target.pid`, [ADR 0061](0061-stopping-a-program-from-its-alert.md)).
Since 0.4.0, `tw.event/5` is the same with where a program was downloaded from, and who signed it
(`target.downloaded_from` and `target.signed_by`, [ADR 0064](0064-downloaded-programs.md)).
Since 0.5.0, `tw.event/6` is the same with two more categories, `skill` ([ADR 0067](0067-booby-trapped-skills.md)) and
`package` ([ADR 0070](0070-packages-as-they-are-installed.md)), and the coding assistant for which a file was opened (`target.assistant`, [ADR 0069](0069-assistants-that-read-secrets.md)).

### The actor is absent only for log events, by type

`Event` holds a `Body` instead of `actor` and `target`:

```rust
pub enum Body {
    Act { actor: Process, target: Target },
    Log(LogRecord),
}
```

A log event cannot have an actor, and every other event must have one: no validation step
can forget it. `Event::actor()` and `Event::target()` return `None` for a log event. In JSON
the layout does not change: a log event simply has no `actor` key, and any other event without
one is refused.

`Process::ppid` becomes `Option<u32>`, written as `null` when unknown. Version 1 still requires
it.

### Log events: the record, unread

Category `log`, produced by sensors. The target holds the record as the sensor read it, for
journald one line of `journalctl --output=json`:

```json
"category": "log", "action": "record",
"target": { "record": "{\"MESSAGE\":\"Failed password for root from …\", …}" }
```

A record is at most 64 KiB (`RawText::MAX_LEN`), more than journald stores in one line by
default (`LineMax=48K`). The sensor cuts a longer one explicitly, like argv, and writes
`record_original_bytes`, so a padded record is visible to rules instead of silently shortened.
A record that is valid UTF-8 as a whole is cut on a character boundary, so it stays text; any
other record is cut at exactly 64 KiB, on a byte.

The event's `time` is when the sensor read the record. Events built from it use the time
journald itself recorded on receipt (`__REALTIME_TIMESTAMP`), never a time written inside the
message, which the sender controls.

### Authentication events: built by `tw-core`

This category lands in a second PR of TW-ENG-001, right after the rest of this record; it is
described here so the version is decided once.

Category `authentication`, produced only by `tw-core`'s parser (TW-IDN-001), with `caused_by`
pointing at the log event it was parsed from:

```json
"category": "authentication", "action": "login",
"actor": { "pid": 812, "ppid": null, "uid": 0, "exe": "/usr/sbin/sshd" },
"target": {
  "service": "sshd", "outcome": "failure", "user": "root",
  "method": "password", "source_ip": "203.0.113.7", "source_port": 51234
}
```

- `actor` comes from the fields journald sets itself (`_PID`, `_UID`, `_EXE`), which a client
  cannot forge; the parser accepts only records whose `_EXE` it trusts (ADR on the journald
  source).
- `service` (the PAM service: `sshd`, `sudo`, `login`) and `method` (`password`,
  `keyboard-interactive/pam`) are `Keyword`s: at most 64 bytes of lowercase ASCII letters,
  digits, `.`, `_`, `-` and `/`. Trusted programs choose them, and rules compare them.
- `outcome` is `success` or `failure`.
- `user` is `RawText` (below): the attacker chooses it, and sshd logs whatever it was sent
  (`Invalid user …`). Linux names are 32 characters at most, so it is cut at 1 KiB, explicitly
  like argv: `user_original_bytes` keeps the original length. A cut name is still counted;
  refusing it would let an attacker hide attempts behind long names.
- `source_ip` and `source_port` are present for a remote attempt; a port without an address is
  refused. An IPv4 address mapped into IPv6 (`::ffff:203.0.113.7`) is one host with two
  spellings: the constructor (`Remote::new`) turns it into plain IPv4, so a parser can never
  build an event that decoding would refuse, and decoding refuses the mapped spelling, so a
  stored event has one. One host cannot split its count between two spellings of its address.
  Grouping IPv6 sources by /64 is the engine's job, not the event's.

### Text that is not UTF-8: `RawText`

journald stores bytes. `journalctl --output=json` writes a field that is not valid UTF-8 as an
array of byte values, and a username sent over SSH can be such bytes. Replacing invalid bytes
(lossy conversion) would change the name silently: two different names could become one, and
a name could be made to look like another.

`RawText` keeps the bytes. In JSON it is a string when they are valid UTF-8 and otherwise an
array of byte values, as journalctl writes them. Each value has one spelling: valid UTF-8
written as an array is refused. `record` and `user` use it; each is cut explicitly past its own
limit (64 KiB for a record, 1 KiB for a username), on a character boundary when the input is
valid UTF-8 as a whole and on a byte otherwise.

**Open issue: the other text fields**
([#14](https://github.com/AlexisPac0/Tracewarden/issues/14)). `FilePath`, `Arg`, `Hostname` and
`ContainerId` are still UTF-8 strings, while Linux paths and arguments are bytes. A sensor can
only convert them lossily today (the heartbeat does, for its own path): the flaw `RawText`
avoids for usernames. This must be decided before the first eBPF sensor (P2) sends real paths
and arguments, most likely by moving those fields to `RawText` in `tw.event/3`.

### Size

The largest possible event is now a log event with a 64 KiB record of control characters,
which JSON writes six bytes each: about 400 KiB, under `MAX_EVENT_JSON_BYTES` (512 KiB),
checked by `tests/size.rs` with the worst case of each category. An authentication event, with
its username cut at 1 KiB, stays far below. Bytes that are not UTF-8 cost at most four bytes
each (`255,`), less than escaped text.

### Old journals stay valid

The journal's hash chain covers each record's bytes as stored; reading decodes a copy and
never writes it back, and appending only adds records. A journal written by the last
`tw.event/1` build is committed as a fixture (`crates/tw-core/tests/fixtures/journal-v1/`):
every later build must verify its whole chain, read every event and append to it. A schema
change that fails this test breaks old journals.

## Consequences

- Rules can match authentication events by field, and the engine never reads a log line.
- `tw-sensor` stays free of parsing: it frames records, it does not read them.
- Old journals stay readable; an older build refuses version 2 events clearly.
- Every caller that built `Event { actor, target }` now builds `Body::Act { actor, target }`.
- A `Keyword` refuses anything outside its character set, so a parser must handle a service
  or method it cannot represent (refuse the record and count it) rather than invent one.
- No new dependency.

## Alternatives considered

- **Adding the categories to `tw.event/1` as an allowed extension:** no new version to handle,
  but the label would stop naming one shape; an older reader would refuse a "version 1" event
  it was built for, with an error about an unknown category.
- **`actor: Option<Process>` with a validation check:** smaller change, but every producer
  could build an invalid event, and only a runtime check stands between it and the journal.
- **The sensor as the actor of a log event:** fills the field with something false.
- **A separate log event type on the bus:** two types for every subscriber, the journal and the
  framing, for what is one more category.
- **Lossy UTF-8 or base64 for usernames:** lossy changes the name; base64 hides even valid
  text from a reader and differs from what journalctl writes.
- **A closed enum for services and methods:** tighter, but every new PAM service would need a
  schema change.
