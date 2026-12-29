# 0012. Rule format `tw.rule/1`

- Status: Accepted
- Date: 2026-12-10

## Context

Phase P1 brings the first detections: brute force on SSH, `sudo` and local login (TW-IDN-001)
and a successful login after failures (TW-IDN-002). They need a rule format (TW-ENG-002) that
the next task, windowed and sequence rules (TW-ENG-005), can extend without breaking.

A rule file is input. `tw-core` will load rules only from a directory owned by root and not
writable by anyone else, and rules will be signed later ([threat model](../THREAT_MODEL.md)),
but a broken or hostile file must still fail loudly when it is loaded: with an error that names
the file, the line and the rule, never with a crash, and never as a rule that silently never
fires.

The documentation said YAML until now. Sigma rules, which are YAML, come in P3.

## Decision

### TOML, one rule per file

Rules are TOML files, one rule per file, named after the rule's catalogue ID:
`rules/<domain>/<TW-ID>.toml`, for example `rules/identity/TW-IDN-001.toml`. The loader checks
that the name matches the `id`.

TOML is already what `tw-core` reads for its configuration, so the format adds no crate: the
engine uses `toml`, `serde` and the schema types, all already in `Cargo.lock`. The TOML parser
refuses duplicate keys (the specification forbids them) and nesting deeper than 80 levels;
cargo-deny bans its `unbounded` feature, which would lift that limit. Sigma rules will be
imported and converted to this format, with their own decision in P3.

### A declared version, decoded strictly

The first key is `format = "tw.rule/1"`. The engine reads it first, so a file written for
another version fails with an error naming that version; then it reads the whole file, where
any unknown key is an error, as for events ([ADR 0007](0007-event-schema-implementation-and-bus.md)).

`tw.rule/1` stays open during P1, like `tw.event/2` ([ADR 0011](0011-event-schema-v2.md)): P1
tasks may add to it, which is how TW-ENG-005 adds `count` and `sequence`. It is frozen at the
first release; any change after that is `tw.rule/2`, and the engine then reads both. Since 0.2.0,
`tw.rule/2` is the same with an `[after]` table: a rule that follows others
([ADR 0047](0047-secrets-that-leave.md)). `tw.rule/3` has two more operators, `folder` and `extension`
([ADR 0057](0057-booby-trapped-projects.md)).

### What a rule says about itself

| Key | Required | Rule |
| --- | --- | --- |
| `id` | yes | `TW-` + 2 to 5 capital letters + `-` + 3 digits; the file is named after it |
| `title` | yes | 1 to 120 bytes, one line, no control or invisible character; shown in alerts |
| `severity` | yes | `info`, `low`, `medium`, `high` or `critical` |
| `attack` | yes | 1 to 8 MITRE ATT&CK technique IDs, `T1110` or `T1110.001`; only the shape is checked, there is no offline copy of ATT&CK |
| `learn` | yes | a learning sheet topic: `ssh-bruteforce` is `learn/ssh-bruteforce.md` |
| `category` | yes | the category of the events the rule reads: `process`, `file`, `authentication`, `file_change`, `web_request`, `device`, `port` or `system` |
| `about` | no | 1 to 4 fields the alert names, such as `target.path`: for a rule on single events, which has no `by` (ADR 0017) |
| `description` | no | up to 4 KiB, may span lines |

`learn` is a name of lowercase ASCII letters, digits and `-`, never a path: no rule can point
`tracewarden learn` outside `learn/`.

`category` is never `log`: rules read the events `tw-core` parsed from log records, never the
records themselves (ADR 0011).

Whether a rule is enabled, and whether it may trigger a response, belong to profiles and
responses, not to the rule file.

**IDs 900 to 999 are reserved, in every domain, for test fixtures.** They never appear in the
catalogue, and the loader refuses them under the real `rules/` tree. The fixture used in this
record is `TW-IDN-901`.

### Conditions

A rule has `[[match]]` blocks, which must all hold, and `[[except]]` blocks, none of which may
hold. Each block names one field and one operator:

```toml
# crates/tw-engine/tests/fixtures/rules/identity/TW-IDN-901.toml
format = "tw.rule/1"
id = "TW-IDN-901"
title = "Failed login as root from a remote host"
severity = "medium"
attack = ["T1110.001"]            # Brute Force: Password Guessing
learn = "ssh-bruteforce"
category = "authentication"

[[match]]
field = "target.outcome"
equals = "failure"

[[match]]
field = "target.user"
equals = "root"

[[match]]
field = "target.source_ip"
present = true                    # remote only: a local `su` failure has no source

[[except]]
field = "target.source_ip"
cidr = ["10.0.0.0/8", "192.168.0.0/16", "fd00::/8"]
```

A field is named by its path in the event's JSON, as the journal shows it:

| Field | Events | Operators |
| --- | --- | --- |
| `source`, `action`, `host` | all | `equals`, `in`; also `prefix` on `source` |
| `container.id` | all, optional | `equals`, `in`, `present` |
| `actor.pid`, `actor.uid` | all but file_change, web_request and device | `equals`, `in` |
| `actor.ppid` | all but file_change, web_request and device, optional | `equals`, `in`, `present` |
| `actor.exe` | all but file_change, web_request and device | `equals`, `in`, `prefix`, `suffix`, `under` |
| `target.exe` | process | `equals`, `in`, `prefix`, `suffix`, `under` |
| `target.path` | file, file_change | `equals`, `in`, `prefix`, `suffix`, `under` |
| `target.secret` | file, optional | `equals`, `in`, `present` |
| `target.scrambled` | file, optional | `present` |
| `target.after.kind` | file_change, optional | `equals`, `in`, `present` |
| `target.privilege` | file_change, optional | `equals`, `in`, `present` |
| `target.service` | authentication | `equals`, `in` |
| `target.method` | authentication, optional | `equals`, `in`, `present` |
| `target.outcome` | authentication | `equals`, `in` |
| `target.user` | authentication | `equals`, `in`, `prefix` |
| `target.source_ip` | authentication, optional; web_request | `equals`, `in`, `cidr`, `present` |
| `target.source_port` | authentication, optional | `equals`, `in`, `present` |
| `target.uri` | web_request | `equals`, `in`, `prefix` |
| `target.status` | web_request | `equals`, `in` |
| `target.sign` | web_request, optional | `equals`, `in`, `present` |
| `target.fallback` | web_request, optional | `present` |
| `target.vendor_id`, `target.product_id` | device | `equals`, `in` |
| `target.vendor`, `target.product`, `target.serial` | device, optional | `equals`, `in`, `prefix`, `present` |
| `target.is.keyboard`, and the other kinds (ADR 0020) | device, optional | `present` |
| `target.new` | device, port, optional | `present` |
| `target.protocol` | port | `equals`, `in` |
| `target.address` | port | `equals`, `in`, `cidr` |
| `target.port_number` | port | `equals`, `in` |
| `target.what` | system (ADR 0032) | `equals`, `in` |
| `target.name`, `target.command` | system, optional | `equals`, `in`, `prefix`, `present` |
| `target.suspicious` | system, optional | `present` |

- `equals` takes one value, `in` a list (any of them), `prefix` the start of the value and `suffix`
  its end, `under` a path and all that is in it (one, or a list for these three), `cidr` a list of address blocks, `present` `true` or `false`. One operator per block; OR across
  fields takes a second rule.
- Not exposed yet: `target.argv` (rules on arguments need list semantics, with the first
  process rules in P2), the truncation markers, and the event's `id`, `time` and `caused_by`.
- **Everything is checked when the rule is loaded.** The field must exist for the rule's
  category, so a typo is an error listing the real fields. The operator must fit the field.
  Each value goes through the schema's own checks, so a value no event can hold is refused as
  "can never match": `target.service = "SSHD"` (a `Keyword` is lowercase), a username over
  1 KiB, port 65536, an IPv4-mapped address (events hold the IPv4 address, ADR 0011), a CIDR
  block with host bits set (`10.0.0.1/8`) or a source starting with `tw-sensor.`.
- **Comparisons are exact, on bytes.** `target.user` is `RawText`: the rule's string is
  compared byte for byte with the name, with no case folding and no Unicode normalisation; a
  name that is not UTF-8 never equals a UTF-8 value, and `prefix` works on bytes too. A CIDR
  block of one family never holds an address of the other.
- **An absent field makes the condition false**, whatever the operator, except
  `present = false`. In `[[match]]` the rule does not fire; in `[[except]]` the event is not
  excluded. Exceptions must stay narrow; an absent value must never silence a detection.
- **`[[except]]` refuses `prefix` on the fields an attacker chooses**, `target.user`,
  `target.source_port` and `target.uri`, or `except target.user prefix "svc_"` would let them avoid detection by
  trying `svc_root`; an exact `equals` or `in` stays allowed, as a deliberate choice.
- **Events the sensor sends about itself never match** (a `source` starting with `tw-sensor.`,
  such as the heartbeat of [ADR 0009](0009-sensor-socket.md)).

### Path prefixes

What follows is for paths that start with `/`. One that starts with a letter and `:\` is a path of Windows: its separator is `\`, and the case is not looked at (ADR 0032). In `C:\Users\*\AppData`, `*` stands for any user but `Public`, and nothing else (ADR 0034); so it does in `/home/*/.config`, which is `/var/home/*/.config` too (ADR 0039).

A byte prefix on a path is a bypass: `except actor.exe prefix "/usr/bin"` would also exclude
`/usr/bin-evil/payload`. A `prefix` on a path field (`actor.exe`, `target.exe`, `target.path`)
must end with `/`, and the error says why.

`prefix` also assumes canonical paths: `/usr/bin/../../tmp/x` starts with `/usr/bin/`. Sensors
must therefore send resolved paths, with no `..` and no symlink, starting with the first eBPF
sensor (P2), together with the move of paths to bytes
([#14](https://github.com/AlexisPac0/Tracewarden/issues/14)). Until then, and as a second
guard after, a path prefix in `[[except]]` never excludes a path that is visibly not canonical:
relative, or with an empty, `.` or `..` component. In `[[match]]` the prefix is compared as
written, so no detection is lost this way. A symlink cannot be seen in the text; only the
sensor can resolve it.

### A path and what is in it

Settings are often a file and a folder: `/etc/sudoers` and `/etc/sudoers.d/`. `under =
["/etc/sudoers", "/etc/sudoers.d"]` is both, by whole names: `/etc/sudoers.bak` is in neither. In
`[[except]]`, it does not trust a path that is not canonical, as `prefix` does not.

### Path suffixes

`suffix = "/.ssh/authorized_keys"` finds a file in any home, which no list of homes would. It must start
with `/`, or `authorized_keys` would also match `not-authorized_keys`.

It is for `[[match]]` only. Anyone can make a path that ends as they like: `except actor.exe suffix
"/usr/bin/ssh"` would exclude `/tmp/usr/bin/ssh`.

### No regular expressions yet

No P1 rule needs one: `tw-core`'s parser turns log lines into typed fields, and a regular
expression over a raw line is what ADR 0011 avoids. When a rule needs one (probably arguments,
in P2), it will be the `regex` crate only, which runs in linear time, with its size limits set
and a cap on the pattern length. A backtracking engine is never used: a crafted value could
make it run for minutes.

### Limits and errors

| What | Limit |
| --- | --- |
| A rule file | 64 KiB, checked before parsing |
| Conditions in a rule | 32, `match` and `except` together, at least one `match` |
| Items in an `in` or `cidr` list | 1024 |
| TOML nesting | 80 (the parser's limit) |
| Rule files in a tree, directory depth | 1024 files, `rules/` and one level of domains; at most 4096 entries read per folder |
| Each value | the limit of its schema type |
| A test file (`cargo xtask test-rules`) | 1 MiB and 10 000 events, lines counted before decoding |
| Keys tracked by one windowed rule | 4096, oldest dropped, reported at most once an hour |
| `collect` | 32 distinct values per field and key, each cut at 128 bytes |

Lists are hash sets, so a rule's cost per event does not grow with the length of an `in` list.
An error reads `rules/identity/TW-IDN-001.toml:14:9: TW-IDN-001: match #3 ("target.usr"): …`;
every value it quotes, and the parser's own message, is escaped and cut, so it is safe to log.
Duplicate IDs across the tree are refused, naming both files. The loader does not follow
symlinks, and reports every broken file, not only the first.

### Where the code lives

Decoding, checks and matching are in `tw-engine`, a library that runs without any privilege and
is tested without root. `tw-core` will call it with the rules directory once it checks the
directory's owner and mode (TW-ENG-015). Nothing about rules runs in `tw-sensor` or `tw-act`.

The format lands in steps, all under TW-ENG-002. The first pull request decodes rule files:
the version, the metadata, and the shape and limits of the conditions. The next one checks each
condition against the event schema and matches events; until it lands, the engine reads rules
but evaluates none. The directory loader and `cargo xtask test-rules` follow.

### Rule tests

Test events sit next to their rule, one event per line (JSON Lines), decoded strictly as
`tw.event/2`:

```text
rules/identity/TW-IDN-001.toml
rules/identity/TW-IDN-001.tests/positive-*.jsonl    # the rule fires at least once
rules/identity/TW-IDN-001.tests/negative-*.jsonl    # the rule never fires
```

One file can hold a sequence, such as five failures, for windowed rules. `cargo xtask
test-rules` loads every rule and fails when a rule has no positive or no negative file, when a
file does not give its result, when a test folder has no rule, when the learning sheet is
missing or lacks one of the five headings of [learn/README.md](../../learn/README.md), or when a
rule's ID is not in [FEATURES.md](../FEATURES.md), so the catalogue and the rules cannot drift
apart. Fixture IDs (900 to 999) are refused under `rules/`.

### Windows and sequences (TW-ENG-005)

Their place in `tw.rule/1` was fixed before their code, as ADR 0011 fixed the authentication
category. A rule has a `[count]` table, a `[sequence]` table, or neither, never both.

```toml
# TW-IDN-001, sshd part: 5 failures from one source in 2 minutes
category = "authentication"

[[match]]
field = "target.service"
equals = "sshd"

[[match]]
field = "target.outcome"
equals = "failure"

[count]
by = ["target.source_ip"]     # 1 to 4 fields, checked like a match field
at_least = 5                  # 2 to 100
within = "2m"                 # <n>s, <n>m or <n>h, from 1s to 24h
collect = ["target.user"]     # optional, up to 4 fields: listed in the alert
# distinct = "target.user"    # optional: count the different values of this field, not the events
```

```toml
# TW-IDN-002: a success after failures from the same source; [[match]] filters every step
[sequence]
by = ["target.source_ip"]
within = "10m"
collect = ["target.user"]     # listed in the alert: the users tried

[[sequence.step]]
at_least = 3                  # 1 to 100, first step only; set with the rule, in TW-IDN-002
match = [{ field = "target.outcome", equals = "failure" }]

[[sequence.step]]
match = [{ field = "target.outcome", equals = "success" }]

[[sequence.raise]]            # up to 4; higher severity when the success is for a user that also failed
same = ["target.user"]
severity = "critical"
```

How they are evaluated:

- **State lives in `tw-engine`**, one state per rule. The engine never reads a clock: the
  caller passes its own time with each event, so tests are deterministic and need no privilege.
- **A key is the values of the `by` fields.** IPv6 sources are grouped by /64 (one host usually
  holds a whole /64); IPv4 sources by address. A `by` field the event lacks is a key value of
  its own, "absent": an absent value must never silence a detection.
- **Time is the event's own**, which for authentication events is when journald received the
  record (`__REALTIME_TIMESTAMP`), never a time written in the message, and never the time it
  arrived at the engine.
- **Events too far in the future or past are left out of windows**: more than 5 minutes ahead
  of `tw-core`'s clock or more than 1 hour old, bounds a later configuration can change. They
  are still journaled, and counted in a counter that `tracewarden status` shows (TW-ENG-015),
  so clock trouble or a replay is visible.
- **A clock that steps back does not blind a key.** If the clock jumps ahead and then steps
  back (chrony stepped 3542 seconds on a development machine; unauthenticated NTP can be pushed
  by an attacker), a key's newest event stays dated in the future and every new event for it
  would look late for up to an hour. So a key whose newest event is more than 5 minutes ahead
  of `tw-core`'s clock starts again from the next event, counted (`clock_reset`), and such keys
  are the first dropped when the state is full. A step back of less than 5 minutes is still
  trusted, so a key can miss events for at most that long.
- **The window.** A key keeps the times of its latest `at_least` events. The rule fires when
  the newest and the oldest of them are at most `within` apart (both ends included). An event
  that arrives late still counts if it falls within `within` of the key's newest event; an
  older one is left out and counted (`late`). A key quiet for longer than `within` starts again
  from zero.
- **Counting values.** With `distinct`, a key keeps the latest event of each value of that field, and `at_least` is a number of
  values: five names tried once each, not one name tried five times. An event without the field is a value of its own. The field
  cannot be in `by`, where it has one value for each key.
- **Firing again.** A key fires once when it reaches `at_least`. While its burst goes on, it
  fires again at most once an hour (unless rate limiting held its alert back, ADR 0013), with
  the number of events since its last firing; a brute force that lasts a day gives about 24
  alerts, not thousands, and is never silent.
- **State is bounded.** A rule tracks at most 4096 keys; past that, the key whose newest event
  is oldest is dropped. `collect` keeps at most 32 distinct values per field and key, plus a
  count of the others; each value is cut at 128 bytes (distinct values are told apart before
  the cut), so long usernames cannot grow the state. A budget for all rules together is
  [#30](https://github.com/AlexisPac0/Tracewarden/issues/30).
- **A full state is reported, not only counted.** Dropping keys is an evasion path: an attacker
  who guesses slowly from one address and sends failures from 4096 other /64s in between (easy
  from one IPv6 /48) gets their own key dropped before it reaches `at_least`. So a rule that
  drops keys says so, at most once an hour, with the number of keys dropped since it last
  said so; `tw-core` turns this into an alert (TW-SELF-008: "detection state full for
  TW-IDN-001: N keys dropped").
- **Sequences have exactly two steps in P1**: a run of events, then a final one. That is what
  TW-IDN-002 needs; more steps are refused until a rule needs them. Each step needs a
  condition, and step conditions count toward the 32 of a rule. An event that matches both
  steps counts in the run.
- **When a sequence fires.** Run events are kept per key as in a count window: the latest
  `at_least`, with the same bounds, `late` events and restart after a quiet `within`. A final
  event fires when it and the key's latest `at_least` run events are at most `within` apart.
  A final event never creates or changes a key, so a success never erases the failures before
  it, whether it fired or not; otherwise an attacker with any valid account could log in
  between guesses to reset the trail. Only the window expires them. While the run goes on, the
  rule fires again at most once an hour, as a count rule does, except that a firing more severe
  than the key's last one is never held back: logging in first with one's own account must not
  hide the cracked one.
- **`raise`**, up to 4 blocks. Each field in `same` must also be in `collect`, and the severity
  must be higher than the rule's. A block holds when the final event's value of every `same`
  field is among the values collected from the run, compared whole, not cut; the most severe
  block that holds wins. When `collect` overflowed and the final value is not among the 32
  kept, `raise` applies anyway: when in doubt, detect.

Known limits:

- **Low and slow.** One try every 2 minutes and 1 second never fills a 2-minute window, so
  TW-IDN-001 alone misses it; a longer rule (for example 30 failures in 24 hours) can come
  later.
- **Sequences are judged in arrival order.** A failure that arrives after the success, even
  with an earlier time, does not make it fire afterwards. journald hands records over in order.

## Consequences

- A typo, a wrong type or an impossible value is an error at load time, naming the file, the
  line and the rule.
- Rules never read log lines or the sensor's own events, and an absent value never excludes an
  event.
- Every new event field must be added to the engine's field table to be usable in rules;
  a test checks that every name in the table is a JSON path of the events it applies to.
- No new crate: `tw-engine` uses `toml`, `serde` and `tw-schema`.
- Fixture IDs 900 to 999 are taken out of every domain of the catalogue.
- Sensors must send canonical paths before path prefixes can be trusted (P2, issue #14).
- The documentation that said YAML (rules/README.md, FEATURES.md) now says TOML.
- Windowed rules hold state: up to 4096 keys each, about 300 bytes per key keyed by address and
  up to about 5.5 KiB with long usernames collected. A budget across rules is #30.

## Alternatives considered

- **YAML.** `serde_yaml` is archived, so it would mean a newer, less proven crate. YAML guesses
  types (in YAML 1.1, `no` is `false`), and anchors and aliases can expand a small file into a
  huge one.
- **JSON.** No comments, and rules need them.
- **Sigma as the native format.** It needs a field mapping, case-insensitive and regular
  expression modifiers, and a condition language: too much for P1. It is imported later.
- **Several rules per file.** One file per rule keeps the ID, the file and the tests together,
  as rules/README.md already decided.
- **An expression language** (`target.user == "root" && …`): one more parser to write and
  secure, and worse error messages than a field and an operator per block.
- **Fields as TOML keys** (`target.user = "root"`): in TOML, a dotted key creates nested
  tables, so a forgotten pair of quotes changes the meaning; a `field` key is explicit.
- **An absent field matching negated conditions** (as in SQL's `NOT IN` without nulls): an
  attacker who can leave a field empty would then decide which exceptions apply.
- **Regular expressions now, or a backtracking engine at any time**: see above.
