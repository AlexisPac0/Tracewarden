# 0007. Event schema implementation and in-process event bus

- Status: Accepted
- Date: 2026-12-05

## Context

[ADR 0003](0003-event-schema.md) fixed the shape of `tw.event/1`. Implementing it (TW-ENG-001)
forces choices that every later component depends on: how events are typed and validated, how
they are encoded, how IDs and times are represented, and how events move from the sensor
connection to the engine and storage inside `tw-core`. Event content comes from across a trust
boundary (kernel and `tw-sensor` to `tw-core`, see the [threat model](../THREAT_MODEL.md)), so the
schema is also the first line of input validation.

## Decision

### Event types (`tw-schema`)

- **Validated types, checked once.** Every field has its own type whose only constructors check
  it; JSON decoding goes through the same constructors. A value of type `Event` is always valid.
- **Size limits return errors, never silent truncation.** Limits in bytes: host 253, paths 4096,
  container ID 128, `source` 64, `action` 32; argv at most 256 arguments of 4096 bytes and 32 KiB
  in total.
- **Attacker-controlled text accepts every character** (newlines, terminal escapes, any Unicode).
  Rejecting such characters would drop the event and let an attacker hide behind a file name.
  Escaping is the job of whatever displays the text. Only our own identifiers (`source`,
  `action`) have a restricted character set.
- **Explicit argv truncation.** The kernel accepts much larger argv than our limits, so the sensor
  truncates explicitly instead of failing: `Argv::truncating` cuts each argument to 4096 bytes and
  the whole list to 256 arguments and 32 KiB, then sets `argv_truncated: true` with
  `argv_original_count` and `argv_original_bytes`. These three fields are omitted from JSON when
  nothing was cut. Padding is thus visible to rules instead of being a way to evade them.
- **The category is derived from the target.** `Target` is an enum with one variant per category
  (`process`, `file` in P0); `category` is written to JSON from it and checked against the target
  fields on decoding. A process event with a file target cannot be represented.
- **IDs are ULIDs** (`ulid` crate): 128 bits, sortable by creation time, 26-character text form.
- **Times are UTC instants** (`jiff::Timestamp`, nanosecond precision), written in RFC 3339 with
  `Z`, wrapped in our own `Timestamp` type so the dependency stays out of the public API.

### Encoding

- **JSON with serde**, strict: unknown fields and duplicate keys are rejected.
- `schema` must be exactly `tw.event/1`; any other value fails with an error naming the value
  found (truncated and escaped, so errors cannot be used for log injection). The version is
  checked when the `schema` key is read; producers always write it first.
- **Versioned decoding.** The event journal keeps old events, so when `tw.event/2` arrives,
  readers must still decode `tw.event/1`: decoding dispatches on the version, strict per version.
- **Frame size limit (future requirement).** `serde_json` reads a whole string before our length
  checks run, so the Unix socket between `tw-sensor` and `tw-core` must cap the size of a frame
  before decoding it.

### Event bus (`tw-core`)

- **Location:** a module of `tw-core`, which becomes a library plus a binary. The bus is internal
  plumbing of the unprivileged process; making it a library keeps it testable without privileges.
  It moves to its own crate if another process ever needs it.
- **One bounded queue per subscriber** (`std::sync::mpsc::sync_channel`). Subscribers are fixed
  when the bus is built, so publishing takes no lock. Each event is wrapped once in an `Arc` and
  shared by all subscribers.
- **Publishers never block.** `publish` uses `try_send`; when a subscriber's queue is full, or the
  subscriber is gone, the event is dropped for that subscriber only (drop newest) and its drop
  counter goes up.
- **Counters** (`published`, and `delivered` and `dropped` per subscriber and in total) are
  relaxed atomics, readable at any time. Once publishing stops,
  `delivered + dropped == published * subscribers`.
- **No async runtime yet.** The planned subscribers (engine, storage with SQLite and file writes)
  are synchronous work that fits one thread each, and `try_send` works from synchronous and
  asynchronous code alike. The runtime is chosen, in its own ADR, when the Unix socket API lands.

## Consequences

- Rules and storage never re-validate events; invalid data stops at decoding.
- Strict parsing makes any new field a schema change (`tw.event/2`), which is acceptable because
  `tw-sensor` and `tw-core` ship together, and versioned decoding keeps old journals readable.
- Every sensor must use the explicit truncation helpers rather than building oversized values.
- Drop-newest means a flood arriving after an event cannot push it out of a queue, but the flood
  itself can hide later events. Drop counters must feed the "events dropped" self-protection
  alert, per subscriber.
- Counter snapshots are not atomic as a whole while events are being published.
- New dependencies in `tw-schema`: `serde`, `serde_json`, `ulid`, `jiff`, `thiserror`, and
  `proptest` for tests only. The bus adds none.

## Alternatives considered

- **Category stored as a field and checked against the target:** two sources of truth for one fact.
- **Untagged serde enum for the target:** errors become "did not match any variant", which hides
  the real cause (for example an oversized path), and decoding buffers the whole value.
- **Lenient parsing (ignore unknown fields):** easier evolution, but silently drops data at a trust
  boundary and lets two components read different things from the same event.
- **Rejecting oversized argv:** an attacker pads the command line and the event disappears.
- **UUIDv4 IDs:** not sortable. **UUIDv7:** equivalent to ULID, but ADR 0003 already chose ULID.
- **`chrono` or `time` for timestamps:** both model a date with an offset; `jiff::Timestamp` is
  exactly an instant, and jiff is stable (1.x) with almost no dependencies once time zones are off.
- **`tokio::sync::broadcast`:** one shared ring that drops the oldest events for slow receivers and
  would bring in an async runtime now.
- **`crossbeam-channel`:** since Rust 1.67, `std::sync::mpsc` is built on the same implementation;
  no dependency is needed.
- **A separate `tw-bus` crate:** one more crate in the architecture for a single module.
