# 0013. Loading rules and raising alerts

- Status: Accepted
- Date: 2026-12-18

## Context

The engine can decode rules ([ADR 0012](0012-rule-format.md)) and run them over events, but
nothing runs it yet. TW-ENG-015 wires it into `tw-core`: load the rules at start, feed every
event of the bus through them, keep every firing as an alert in the hash-chained journal
([ADR 0008](0008-hash-chained-event-journal.md)), and show alerts and rule counters in
`tracewarden status` ([ADR 0010](0010-local-status-api.md)).

Each step is an attack surface. A rules folder a user can write is a way to switch detection
off. A rule that fires on every event lets an attacker flood the journal. A journal that cannot
take an alert must not lose it silently. Usernames in alerts are chosen by whoever tries to log
in, and end up printed in an administrator's terminal.

## Decision

### Loading the rules tree

- **Where and when.** `tw-core` loads the tree at `[rules] dir` of its configuration (default
  `/etc/tracewarden/rules`) once, at start. There is no hot reload in P1: changing a rule takes
  a restart of `tw-core`.
- **Every component of the path is checked, from `/`.** None may be a symbolic link: opening a
  file with `O_NOFOLLOW` only protects its last component, and a link anywhere above it
  (`/etc/tracewarden` pointing to a user's folder, for example) would be followed. Each parent
  folder must be owned by root and not writable by group or others, or whoever can write it
  could rename the rules folder and plant another (OpenSSH's `StrictModes` follows the same
  rule). A sticky world-writable folder such as `/tmp` is refused too.
- **Every folder of the tree** is opened with `O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK`, then
  checked with `fstat` on the open descriptor: a directory, owned by root, not writable by group
  or others.
- **Every rule file** is opened with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` and checked with
  `fstat` on the open descriptor before a byte is read: a regular file, owned by root, not
  writable by group or others, at most 64 KiB. A file swapped for a symbolic link between
  listing and opening fails the open; one swapped for a FIFO or a device opens without blocking
  and is refused by `fstat`. Checking the descriptor, not the path, means the file checked is
  the file read.
- **The layout rules are the engine's**, shared with `cargo xtask test-rules`: the walk takes the
  way it reads folders and files as a parameter, `tw-core` passes the checks above, and the test
  command reads test trees plainly, without root.
- **Each rule keeps the SHA-256 of the exact bytes read**, and every alert it raises records it,
  so an alert always says which version of the rule produced it.
- **Loading is partial, and never stops `tw-core`.** A defense agent that refuses to start
  protects nothing, so:

  | What failed | What happens |
  | --- | --- |
  | The rules folder, a folder in it, or a parent fails the checks or cannot be read, the folder is missing, or the tree holds more than 1024 rule files | No rule is loaded: the tree cannot be trusted. |
  | One file fails the checks, or the engine refuses it (bad TOML, duplicate ID, bad layout) | That file is skipped, the others are loaded. |

  Either way, a TW-SELF-009 alert ("Rules refused at load") lists what was refused and why, and
  `tracewarden status` says it.

### Running the rules

- **One engine thread**, a subscriber of the bus named `engine` with a queue of 4096 events,
  holds one rule state per rule. For each event it reads `tw-core`'s clock once and passes it
  as `now` to every rule.
- **Engine drops are reported, not only counted.** If the engine falls behind, the bus drops
  events for it alone. An attacker who floods events could get their own attack dropped, so
  when the engine's subscriber drops events, `tw-core` raises a TW-SELF-008 alert ("Detection
  state saturation"), at most once an hour, with the number of events dropped since the last
  one, and a last time when the engine stops, even within the hour: one more alert cannot
  flood, and without it an attacker who saturates the engine just before a restart leaves no
  trace. This is the same evasion path, and the same alert, as a rule dropping tracked keys
  (ADR 0012).

### The alert format `tw.alert/1`

An alert is one JSON object, versioned and decoded strictly, as `tw.event/2` is: the `schema`
must be exactly `"tw.alert/1"`, unknown fields are refused, and every limit below is checked
when it is read back. It lives in `tw-schema`, next to events, since both are stored data.

```json
{
  "schema": "tw.alert/1",
  "id": "01JFZ8Q2X9M4K8T3V5B6N0P1R2",
  "time": "2026-12-18T10:00:03.12Z",
  "host": "srv-01",
  "feature": "TW-IDN-001",
  "severity": "high",
  "title": "Five failed logins from one source in two minutes",
  "rule": { "file": "identity/TW-IDN-001.toml", "sha256": "9f2c…(64 hexadecimal digits)" },
  "suppressed": { "count": 312, "since": "2026-12-18T09:59:03Z" },
  "detection": {
    "key": [{ "field": "target.source_ip", "value": { "ip": "203.0.113.7" } }],
    "first": "2026-12-18T10:00:01Z",
    "last": "2026-12-18T10:00:03Z",
    "count": 5,
    "repeat": false,
    "events": ["01JFZ8Q2X9M4K8T3V5B6N0P1R3", "…"],
    "trigger": "01JFZ8Q2X9M4K8T3V5B6N0P1R7",
    "collected": [{
      "field": "target.user",
      "values": [{ "value": { "text": "root" }, "cut": false }],
      "others": 0
    }]
  }
}
```

- `id` is the alert's own ULID, `time` is `tw-core`'s clock when it raised the alert, `host` is
  the host it runs on. `feature` is a catalogue ID: the rule's, or a TW-SELF ID for an alert
  about Tracewarden itself. `severity` is after any `raise`.
- `rule` (the rule file under the tree, and its SHA-256) is present exactly when the alert comes
  from a rule. `suppressed` is present when alerts of the same rule were held back by rate
  limiting since the last one let through (see below).
- **Exactly one body**, named after its kind, and it must match `feature`:

  | Body | `feature` | Holds |
  | --- | --- | --- |
  | `detection` | a rule | the key, field by field; first and last event time; count; repeat; the event IDs, oldest first; the trigger; the collected values |
  | `suppression` | a rule | how many alerts of the rule rate limiting held back, the time of the first and last, and a sample of the keys held back, each with its count |
  | `state_full` | TW-SELF-008 | the rule, its SHA-256, keys dropped since its last report, keys dropped in total |
  | `events_dropped` | TW-SELF-008 | events the engine missed since the last report, and in total |
  | `rules_refused` | TW-SELF-009 | rules loaded; refused files, each with its reason; how many more were refused |
  | `alerts_not_written` | TW-SELF-010 | alerts lost since the last report, and in total |
  | `journal_restarted` | TW-SELF-006 | the quarantine folder, the last valid record of the old chain, the reason |
  | `ban` | TW-RSP-001 | the address, the rule, the end of the ban, whether it was simulated ([ADR 0019](0019-bans-simulated-first.md)) |

- **The IDs of Tracewarden's own alerts are reserved.** A rule's alert (`detection` or
  `suppression`) may not use TW-SELF-006, 008, 009, 010 or TW-RSP-001, so a rule cannot pass for a report
  from Tracewarden itself. Other TW-SELF IDs stay open to rules, such as a rule that watches
  Tracewarden's own files. **A new self alert that gets a TW-SELF ID must be added to the
  reserved list** (`SELF_FEATURES` in `tw-schema`); a test fails if the list and the bodies
  disagree.

- **A value** is `"absent"`, `{"text": …}`, `{"integer": …}`, `{"ip": …}` or
  `{"ipv6_network": …}` (a /64 network, host bits zero, as keys group IPv6 sources). Text is a
  string when it is UTF-8 and an array of byte values otherwise, the encoding of `tw.event/2`
  for usernames, so a name that is not UTF-8 is kept exactly.
- **Limits**, all checked on read:

  | Item | Limit |
  | --- | --- |
  | `title` | 1 to 120 bytes, as a rule title |
  | `rule.file`, a refused file | 1 to 256 bytes |
  | Key fields | at most 4; a text value at most 4096 bytes (the longest event field) |
  | Collected fields | at most 4, each with at most 32 values of at most 128 bytes |
  | Event IDs | 1 to 32 |
  | Keys in a suppression | at most 32, each of 1 to 4 fields, a text value at most 128 bytes; together they count at most `count` alerts |
  | Refused files | at most 32; a reason at most 1024 bytes |
  | A field name | 1 to 64 bytes of `a-z`, `0-9`, `_` and `.` |

- **Size bound: 256 KiB** (`MAX_ALERT_JSON_BYTES`). The worst case fills every limit with
  control characters, which JSON writes as six bytes each: a detection comes to about 202 KiB,
  32 refused files with the longest names and reasons to about 242 KiB. A test builds both.
  Readers refuse a larger payload before decoding it.

### Rate limiting

A rule without a window fires on every event it matches, and a windowed rule fires once per
key, so an attacker can make any rule raise alerts at the rate they send events.

- **Per rule**: at most 20 alerts a minute, in bursts of up to 20 (a token bucket). **Across all
  rules**: at most 200 a minute.
- **An alert more severe than the last one of its rule let through is never held back**, by
  either limit, so a flood of low alerts cannot hide a critical one (the rule ADR 0012 applies
  to sequences).
- **Nor is a rule's first alert, or its first after a minute with none let through.** Otherwise
  a flood on ten other rules fills the overall limit, and a new detection is only a count a
  minute later. Alerts held back do not extend that minute, or an attacker could keep a rule
  quiet by making it fire all the time. This adds at most one alert a minute per rule.
- **Critical alerts are exempt from the overall limit**, not from their rule's. High ones are
  not exempt: failed logins from many addresses raise as many high alerts as an attacker wants,
  and the overall limit would no longer limit them.
- **Held-back alerts are counted against their own rule**, whichever limit held them back, so
  every count names a rule. The next alert of the rule carries the count in `suppressed`,
  unless one held back was more severe than it: a low alert must not carry away the count of a
  high one. A count that nothing carried is reported by a `suppression` alert, at the severity
  of the most severe alert held back, a minute after the first of them or when the engine
  stops, so a flood that stops is still reported. `tracewarden status` shows the totals.
- **A source held back is not hidden.** An attacker can spend a rule's tokens on decoys so that
  the alert on their real address is the one held back. Two things keep it visible:
  - *Its key does not count as having fired.* The engine takes the firing back, so the key's
    next event that meets the rule fires again, instead of an hour later (ADR 0012), and is
    raised as soon as a token is free.
  - *The suppression alert names keys*, because decoys that never stop take every token back.
    It names all of them up to 32, and past that a random sample: each distinct key gets a hash
    under a secret drawn for that report, and the 32 smallest are kept. An attacker can
    neither choose nor predict which keys are named, and holding a decoy back a thousand times
    does not make it more likely to be named than an address held back once. Only more distinct
    keys lower the odds. The alerts the named keys do not count were for other keys.
  - So a count with keys to name is never carried by the next alert, where a decoy would
    replace the names with a number: `suppressed` is for rules without a window. Under a flood,
    a windowed rule raises its 20 alerts a minute and one suppression alert.
- **The limits run on monotonic time**, so a wall clock that steps never opens or closes one.
- TW-SELF alerts are not limited: each is already paced, at most once an hour.

### Journal record kind 4

- **Kind 4 is an alert**: its payload is one `tw.alert/1` object of at most 256 KiB. The hash
  formulas do not change, since they already cover the kind. `read` decodes it strictly, as it
  decodes events; like events, `verify` checks its hash and link, not its content.
- **Downgrading** `tw-core` after alerts were written is not supported: an older build sees
  kind 4 as an unknown kind, which it reports as tampering, and moves the newest segment to
  quarantine. Nothing is released yet, so the format stays `tw.journal/1`. **After the first
  release, a new record kind means a new journal version**, so an older build fails with a
  clear error instead.

### When the journal cannot take an alert

The journal is fail-closed: once a write cannot be undone, it refuses every later write and
`tw-core` stops (ADR 0008). Alerts must never be lost without a trace on the way there.

- **Every alert is also logged** by `tw-core`, once, as one escaped line at warn level: feature,
  severity, key, count. The line passes the same rate limits as the alert. Even an alert the
  journal never takes is in the system log.
- **A failed write that the journal could undo** (a full disk, for example) puts the alert in a
  pending buffer of at most 8 MiB, retried every 5 seconds, before events. If the buffer is
  full, the oldest alerts are kept, since they show how an attack started, and the newest are
  counted as lost. Lost alerts are logged at error level, shown in `tracewarden status`, and
  reported by a TW-SELF-010 alert ("Alerts not written") once the journal takes alerts again.
  Alerts are written in the order they were raised, so new ones wait behind those pending. An
  alert that cannot be encoded is lost at once: no later attempt would do better.
- **A journal that refuses every write** stops the storage thread and `tw-core`, as today. The
  engine logs at error level every alert it can no longer hand over.
- **Shutdown** stops the listener, then the engine (which hands over its last alerts), then the
  storage thread (which writes them, tries those pending a last time, syncs and stops). Alerts
  still pending then are lost: only the log can say so.

### Tampering found at open

ADR 0008 moves a tampered newest segment to quarantine and restarts the chain. Once alerts
exist, `tw-core` raises a TW-SELF-006 alert at start with what the restart record holds. Its
severity is critical, where Tracewarden's other alerts about itself are high.

### Status

`tracewarden status` shows:

- the rules loaded and the files refused, with their reasons;
- for each rule: its ID and a short SHA-256, the keys it tracks, its counters (`ahead`,
  `too_old`, `late`, `evicted` as the total since start, not the last report, and
  `clock_reset`), the alerts it raised and the alerts held back, at most a second old;
- the latest 20 alerts written to the journal since `tw-core` started, each with its sequence
  number, and the alerts pending or lost.

Responses keep their 64 KiB limit. Each alert is shown in short: its key, at most 3 other values
and a note, a text value cut at 64 bytes. Each list then has its share of the response (rules
20 KiB, the most active first; refused files 8 KiB; alerts 28 KiB) and shows as many items as fit
in it, with how many more there are. A fixed count per list would not hold the limit: a username
of control characters takes six times its size in JSON.

Every value an attacker can choose (usernames above all, file names, hostnames) is printed with
`tw-schema`'s escaping: control characters, line separators, bidirectional controls and other
invisible characters become `\u{..}`, backslashes are doubled so input cannot imitate an escape, and bytes that are not
UTF-8 become `\x..`. A username cannot move the cursor, clear the screen, write the clipboard
(OSC 52), hide a link (OSC 8) or reorder a line. `--json` writes the same characters as `\uXXXX`,
since JSON lets C1 codes and bidirectional controls through raw.

### A note for the journald source (PR 6, ADR 0014)

`tw-core` logs every alert, and the journald source of PR 6 reads the system log. Its `_EXE`
allowlist (`sshd`, `sshd-session`) already keeps `tw-core`'s own lines out. ADR 0014 must keep
it that way: `tw-core` must never read its own alerts back as events, which would loop.

## Consequences

- `tw-core` detects from the first event after start, and every firing is in the journal, hash
  chained, with the hash of the rule that produced it.
- A typo in one rule disables that rule only; an unsafe rules folder disables all rules. Both
  raise an alert and show in status, and neither stops `tw-core`.
- Changing rules needs a restart until hot reload is decided in its own ADR.
- An attacker can still make alerts be held back, but never silently: the count is in the next
  alert, in a summary alert and in status, and a more severe alert always gets through. With
  decoys on more than 32 keys a minute, their own address may not be named; every event behind a
  held-back alert is still in the journal, and a suppression alert is itself the sign of a flood.
- A sequence held back fires again only at the next final event, which may never come (one
  successful login is enough). Its key is then only in the suppression alert.
- Journals with alerts cannot be read by older builds; documented above.
- `tw-engine` gains `sha2`, already used by `tw-core` and allowed by `cargo deny`.
- New catalogue entries: TW-SELF-009 and TW-SELF-010; TW-SELF-008 now also covers engine drops.

## Alternatives considered

- **Refusing to start when a rule cannot be loaded**: safer against a careless install, but a
  defense agent that does not run protects nothing. Rejected, as for the local API (ADR 0010).
- **All-or-nothing loading of files**: one typo would switch off every detection. Partial
  loading keeps the rest, and the alert names the file.
- **Walking the tree with `openat` from verified folder descriptors**: closes the window
  between checking a folder and opening a file in it, but once every parent is root-owned and
  not writable by others, only root can use that window, and root can change the rules anyway.
  More code for no gain.
- **Stopping `tw-core` when an alert cannot be written**: a full disk would then switch off
  detection. Keeping alerts in memory and saying so loudly keeps detecting.
- **A separate alert log next to the journal**: a second file format, a second chain to verify
  and to anchor. One journal with a new record kind keeps one chain.
- **Reservoir sampling of the alerts held back**, to name keys: an attacker who repeats a few
  decoys fills the reservoir with them. Sampling distinct keys takes repetition out of their
  hands.
- **Hot reload (inotify or `SIGHUP`)**: needs an answer for rule state across a reload and for a
  half-written rule; not needed in P1.
