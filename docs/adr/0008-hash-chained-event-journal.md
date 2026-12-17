# 0008. Hash-chained event journal

- Status: Accepted
- Date: 2026-12-05

## Context

[ADR 0004](0004-storage.md) decided that raw events go to an append-only journal where every
entry is hash-chained to the previous one. Implementing it (TW-SELF-002) means fixing an on-disk
format that will outlive any single build, choosing a hash, telling a power cut apart from
tampering, removing old data without breaking the chain, and being honest about what a hash
chain cannot prevent. The journal lives in the unprivileged `tw-core` and is fed by a "storage"
subscriber of the event bus ([ADR 0007](0007-event-schema-implementation-and-bus.md)).

## Decision

### Format `tw.journal/1`

The journal is a directory of segment files named by the sequence number of their first record,
on 20 digits (`00000000000000000001.twj`), so they sort by name. All integers are little-endian.

```text
segment header, 56 bytes:
  magic "TWJOURNL" | version u32 = 1 | reserved u32 = 0 | created_at i64 (Unix ns) | prev_hash [32]

record:
  len u32 | seq u64 | prev_hash [32] | kind u8 | payload [len] | hash [32]
```

- `seq` starts at 1 and grows by one per record across segments.
- `kind` 1 is an event (its `tw.event/1` JSON), 2 a prune marker, 3 a chain restart (a strict
  JSON object: `quarantine`, `last_seq`, `last_hash`, `reason`, readable by a person inspecting
  the files). Since [ADR 0013](0013-rules-loading-and-alerts.md), 4 is an alert (`tw.alert/1`).
  Unknown kinds are refused.
- `len` may not exceed `tw_schema::MAX_EVENT_JSON_BYTES` (512 KiB), the largest JSON a valid
  event can encode to, checked by a test that builds the worst case.
- Segments rotate when the next record would make them exceed a configurable size (64 MiB by
  default); a segment always takes at least one record.

### Hashing: SHA-256, with domain separation

```text
header_hash = SHA-256("tw.journal/1 header" || version || created_at || prev_hash)
record_hash = SHA-256("tw.journal/1 record" || seq || prev_hash || kind || len || payload)
```

**The header is a link of the chain.** A segment header holds the hash of the last record of the
previous segment (32 zero bytes for the first segment ever), and the first record of the segment
holds the header's hash as its `prev_hash`. Changing any header byte, including `created_at`
used by retention, therefore breaks the chain. Each record also stores its own hash, which lets
verification tell "this record was edited" from "a valid record is in the wrong place".

SHA-256 rather than BLAKE3:

- the future mitigations speak SHA-256: TPM 2.0 PCRs and NV indexes, and any machine that should
  check an exported head hash with `sha256sum` or `openssl`;
- throughput is not a constraint: with CPU SHA extensions SHA-256 hashes about 1 to 2 GB/s, far
  above the event rates in the performance budget;
- `sha2` 0.10 (RustCrypto) is pure Rust with few dependencies; `blake3` adds a C build step for
  its fast paths. BLAKE3's strengths (speed, tree hashing) do not matter for a sequential chain.

### Writing and durability

- Each record is written with one `write` call on a file opened in append mode. If a write
  fails, the file is cut back to its last good length; if that also fails, the journal refuses
  further writes rather than append after garbage.
- Fsync policy: after `max_records` records or `max_delay`, whichever comes first (defaults:
  1 000 records, 1 s), plus a timer-driven `sync_if_due` so a quiet period does not leave
  records unsynced. This bounds what a power cut can lose.
- Rotation syncs the old segment, creates the new one, writes and syncs its header, then syncs
  the directory so the new file name survives a crash.

### Crash versus tampering

On open, the last segment is read and checked. Only the end of the last segment can be torn,
and only in the two ways a power cut leaves a file:

- the last record is **incomplete**: its declared length (within the maximum) runs past the end
  of the file;
- the file **ends in zeros** and the zero run starts inside the first record that fails and
  covers at least its whole stored hash: the file size reached the disk before the data did.
  A hash that merely ends in a zero byte (1 chance in 256) does not count, or an edit of the last
  record would pass for a crash that often.

Such a tail is cut, the cut is synced, and open lists the repair in `OpenReport::crashes`, logged
as a warning. A last record that is complete, has non-zero content and a wrong hash is
**tampering**, like any broken hash, link or impossible length (one above the maximum is never
torn, even at the end). A newest header shorter than 56 bytes or made only of zeros (a crash
during rotation) removes that segment, and writing resumes in the previous one.

### Tampering found on open: quarantine and restart

If the last segment is broken in any other way, `open` does not refuse to start (one flipped byte
would then stop all journaling). It:

1. moves every segment into `quarantine/<time>/` inside the journal directory (mode 0700), so
   the evidence is kept as found;
2. starts a new chain from the genesis hash whose first record (kind 3, "chain restart") holds
   the quarantine directory name, the last valid sequence number and hash of the old chain, and
   the reason. The break itself is thus recorded in the new chain;
3. returns `OpenReport` with the tampering, marked `#[must_use]`, and logs it at error level.
   It becomes a `TW-SELF-006` alert once alerts exist.

### Verification

`verify` walks every segment and returns the first break with its segment, offset, sequence
number and reason: modified record, missing record, reordered record, broken link, bad header
(magic, version, reserved bits, length, hash), missing segment, missing oldest segments,
oversized or truncated record, misnamed segment. A reordering is told from a deletion by looking
ahead in the segment for the expected record. A segment must be named after its first record,
because `open` trusts the name of an empty newest segment to continue numbering. A torn tail is
reported separately, not as a break.

### Retention anchored by prune markers

A closed segment is removed once the next segment's `created_at` is older than the retention
window (30 days by default): every record in it was written before the next segment existed.

Removing the oldest segments would leave the first remaining segment pointing to a record that
no longer exists. The deletion is therefore recorded in the chain: before deleting, `prune`
appends a prune marker (kind 2) holding the sequence number and hash of the last record removed,
syncs it, then deletes the files. Verification requires the first remaining segment to start
exactly where the latest marker points (header `prev_hash` equal to the marker's hash), or, with
no marker, at the genesis hash and sequence number 1. Deleting more old segments by hand is
thus detected. Deletions go oldest first, so a crash between writing the marker and the end of
the deletions leaves older segments in place: the journal may start earlier than the marker's
boundary, and those segments still verify because the chain links them back from the segment
the marker points to. A marker pointing to no segment boundary is refused.

Before writing a marker, `prune` walks the segments it would remove and the first one kept. On
any break, a torn end, or a first kept segment without a record (its header, which holds the
expiry time, would then be authenticated by nothing), it removes nothing and logs a warning:
retention must never erase tampering behind a marker that verifies. Expiry follows the wall
clock: a clock set far ahead prunes early, which is the same power as deleting files, and the
marker still records it.

Pruning runs on open, after a rotation and at least hourly, from the storage thread.

### External anchor

`Journal::head()` returns the sequence number and hash of the last record, and
`verify_against(dir, anchor)` checks that the journal still contains that record with that hash:
`TailMissing` if the journal now ends before it, `AnchorMismatch` if that record has another hash
(the chain was rewritten). An anchor older than retention is reported as `AnchorPruned` rather
than passed, except the last record removed, still known from the next segment's header.
Nothing exports the anchor yet; this is the hook for the mitigations below.

### Storage subscriber

A dedicated thread owns the journal and the bus subscription: it appends each event, syncs and
prunes when due between events, and stops after a final sync once the bus is closed. To tell a
quiet bus from a closed one, `Subscriber::recv_timeout` returns `Recv::{Message, Timeout,
Closed}`.

### Files and permissions

The journal directory is created with mode 0700, segment files with 0600, and both modes are set
explicitly so the umask cannot loosen or break them. An existing directory must be a real
directory, not a symbolic link, without any group or other permission, or `open` fails. New
segments are created with `O_CREAT | O_EXCL`, so an existing file or link is never followed. Only
the `tracewarden` user and root can create entries in a 0700 directory.

## Limits

A hash chain makes tampering **visible to whoever checks it from a trusted place**; it does not
make tampering impossible:

1. **An attacker with root, or with the `tracewarden` user, can rewrite the whole chain**: read
   every event, change or drop some, and recompute every hash. The result verifies.
2. **Deleting the newest records at a record boundary leaves a valid chain.** Nothing inside the
   journal says how long it should be; the latest events, often the most incriminating, can be
   cut without breaking anything.
3. **Cutting or zeroing the very end of the last segment looks like a power cut.** It is
   reported as a crash, never silently, but it is not called tampering.
4. Quarantine keeps evidence of tampering in the last segment, but an attacker able to write
   there can also delete the quarantine directory.

Future mitigations, each giving an observer the attacker cannot rewrite:

- **Export the head hash off the machine** at regular intervals (remote syslog, a second host,
  the hub); `verify_against` then detects a rewritten chain (1) and a cut tail (2, 3).
- **TPM**: extend an NV index with the head hash, or bind it to a monotonic counter, so a rollback
  of the journal cannot be hidden from a later boot.
- **Forward-secure sealing**, as journald's FSS: records are also authenticated with a key that
  evolves and whose old versions are erased, so a later intruder cannot forge earlier entries.
- **Hypervisor view (P5)**: a host-side copy of the head hash, out of the guest's reach.

## Consequences

- Deleting, editing or reordering an entry, a middle segment or a header is detected by `verify`.
- A crash costs at most the records written since the last sync, and is reported.
- Tampering found on open never stops journaling and is recorded in the new chain.
- Reading the journal back treats it as untrusted input: lengths are checked before allocation
  and payloads are decoded with the strict `tw.event/1` decoder.
- New dependencies in `tw-core`: `sha2`, `thiserror`, `tracing` (logs, as CONTRIBUTING says), and
  `tempfile` for tests only.

## Alternatives considered

- **BLAKE3**: faster, but not what TPMs and standard tools use, and a heavier dependency.
- **A keyed MAC (HMAC) instead of a plain hash**: the key would live where the same attacker can
  read it, so it adds nothing until the key is held elsewhere (TPM, forward-secure sealing).
- **Trusting the first remaining header after retention**: simpler, but deleting the oldest
  segments by hand, which may hold the start of an intrusion, would go unnoticed.
- **Refusing to open a tampered journal**: loud, but one flipped byte would stop all journaling.
- **Treating any bad last record as a crash**: an edited last record would be cut silently as a
  power cut; only incomplete and zero-filled tails are what a crash actually produces.
- **SQLite or a log-structured store**: no built-in chaining, and much more code to trust.
