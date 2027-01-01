# Architecture

Tracewarden runs as three processes split by privilege level and linked by a single event bus.
Everything that parses or analyses data an attacker may control runs without privileges,
on the model of OpenSSH's privilege separation. Decisions behind this design are recorded in
[docs/adr](adr/).

## The three processes

| Process | Privileges | Role |
| --- | --- | --- |
| `tw-sensor` | root, reduced to what is needed after loading | Loads eBPF programs, reads journald, fanotify, udev and network sources, normalises events and sends them to `tw-core`. Little logic, little code. |
| `tw-core` | Dedicated `tracewarden` user, no privileges | Event bus, rule engine, correlation, provenance graph, storage, local API, learning sheets. Most of the code. |
| `tw-act` | root, closed list of actions | Pauses ransomware and thieves of passwords, whose connections it closes ([ADR 0030](adr/0030-pausing-ransomware.md), [ADR 0050](adr/0050-stopping-a-thief-of-passwords.md)), or ends them on Windows ([ADR 0035](adr/0035-ending-ransomware-on-windows.md)); stops the tools that let someone elsewhere control this machine, services included ([ADR 0052](adr/0052-who-controls-this-machine.md)); cuts the network ([ADR 0051](adr/0051-cutting-the-network.md)); later bans, quarantines files, snapshots VMs. Only when `tw-core` asks, and it checks each request itself. Small enough to be audited line by line. |

Interfaces (CLI, terminal UI, web dashboard) only talk to the `tw-core` API, over a Unix socket
restricted to the `tracewarden` group. No network port is open by default. The audit-only mode
reuses the engine and the checks in a single process, without any daemon.

## Life of an event

1. Something happens: an eBPF program sees another one start ([ADR 0027](adr/0027-which-programs-start.md)), or a log gets a line.
2. It reaches `tw-sensor`, through a ring of the kernel for the first.
3. `tw-sensor` leaves out what repeats, and writes the rest as an event.
4. `tw-core` appends it to the journal, updates the provenance graph and evaluates the rules.
5. An alert is correlated with earlier ones and gets a confidence score, its ATT&CK technique and its learning sheet.
6. If a response is configured, `tw-core` asks `tw-act`, or only simulates it. Bans are simulated ([ADR 0019](adr/0019-bans-simulated-first.md)): `tw_core::bans` decides whom to ban, and `tracewarden bans` shows it. Ransomware and thieves of passwords are stopped if the owner asked for it ([ADR 0066](adr/0066-stopping-for-real.md)): `tw_core::pauses` decides, and `tw-act` checks.
7. The notification goes out and the alert shows in the interfaces.

## Event schema

One versioned format for every source, inspired by OCSF so events can be exported to other tools
([ADR 0003](adr/0003-event-schema.md)). Simplified example:

```json
{
  "schema": "tw.event/6",
  "id": "01JF7Q2X9M4K8T3V5B6N0P1R2S",
  "time": "2026-12-05T15:51:02.481Z",
  "host": "fedora-laptop",
  "source": "ebpf.exec",
  "category": "process",
  "action": "exec",
  "actor": { "pid": 4182, "ppid": 4120, "uid": 1000, "exe": "/usr/bin/bash" },
  "target": { "exe": "/tmp/.x/run", "argv": ["/tmp/.x/run", "-d"] },
  "container": null,
  "caused_by": "01JF7Q2W3A8C6E2G4J7K9N1Q3S"
}
```

`caused_by` links each event to its cause: it is what the provenance graph is built from.

Categories are `process`, `file`, `authentication`, `log`, `file_change`, `web_request`, `device`, `port`, `connection`, `system`,
`control` and `extension`
([ADR 0011](adr/0011-event-schema-v2.md)). A `log` event carries a record as a sensor read it,
for example one line of `journalctl --output=json`, and has no actor: the sensor does not read
the record, so it cannot know who wrote it. `tw-core` parses it and publishes an
`authentication` event (service, outcome, user, method, source address) whose `caused_by`
points at it. Text that may not be valid UTF-8, such as a log record or a username, is kept
byte for byte (`RawText`), written as an array of byte values when it is not UTF-8; a username
is cut at 1 KiB, explicitly.

A `system` event ([ADR 0032](adr/0032-event-log-of-windows.md), and [ADR 0054](adr/0054-the-firewall-that-is-turned-off.md) on Linux) says what was done to the machine: a service installed, the antivirus
turned off, a log emptied. It has no actor, as Windows does not always say which program did it.

A `file_change` event ([ADR 0017](adr/0017-watching-files.md)) says that a watched file is not as it was,
with what it was and what it is, but not what it holds. It has no actor either: a sensor that compares
does not see who did it. One about a program that runs with more rights than whoever starts it says which ones
(`privilege`, [ADR 0025](adr/0025-programs-with-more-rights.md)).

A `file` event ([ADR 0022](adr/0022-who-reads-secrets.md)) says that a process opened a file worth stealing, with the kind
of secret in it (`secret`), such as the passwords of a browser or a token of GitHub ([ADR 0028](adr/0028-tokens-of-developers.md)). Or it says that a process wrote a file whose content now looks like chance (`scrambled`), as
ransomware does ([ADR 0029](adr/0029-files-turned-to-noise.md)). A webcam or a microphone is one too
([ADR 0023](adr/0023-webcams-and-microphones.md)): its path is that of the device. So are the keyboard, the screen and the clipboard
([ADR 0048](adr/0048-who-watches-you.md)): the event says who listens, never what is typed, shown or copied. When the actor is an interpreter, `script` is what it runs.

`seals` holds the SHA-256 of the files named by the event that the owner said are normal, and nothing else ([ADR 0049](adr/0049-saying-that-something-is-normal.md)): the sensor takes it, and the
engine compares it with the one that was approved.

A `control` event ([ADR 0052](adr/0052-who-controls-this-machine.md)) says that a tool that lets someone elsewhere use this machine runs, by its name (`tool`): whether it is new
(`new`), or was there when the sensor first looked (`found`). Its actor is the process of the tool.

An `extension` event ([ADR 0053](adr/0053-extensions-of-the-browser.md)) says that a browser has an extension that it did not have, where it comes from (`origin`) and whether it sees every page
(`sees_all`). It has no actor: the browser does not write who added it. `tw-core` makes it from the file of the browser, which the sensor sends as it is, in pieces.

A `skill` event ([ADR 0067](adr/0067-booby-trapped-skills.md)) says that a skill of a coding assistant looks like a trap: what makes it so (`trap`) and in which file (`file`). It arrives (`arrive`), runs something (`run`), or was there at the start (`found`). Its actor is who wrote it, or what runs. `tw-core` makes it from the
files of the skill, which the sensor sends as they are.

A `package` event ([ADR 0070](adr/0070-packages-as-they-are-installed.md)) says that a package of npm or of Python that was just installed is known as malicious, or hides what it runs: its name and its version (`name`), its folder (`path`), what is wrong (`trap`) and in which file (`file`). Its actor is who wrote it.
`tw-core` makes it as it does for a skill. The public list of malicious packages reaches it the same way, from the home of whoever downloaded it, as `tw-core` cannot read homes.

A `web_request` event ([ADR 0018](adr/0018-reading-web-server-logs.md)) is a request read from the access log of a
web server that was refused or looks like an attack: its address, path, status, and what it looks like (`sign`).
The log does not name the process that answered, so it has no actor.

A `device` event ([ADR 0020](adr/0020-usb-devices.md)) says that something was plugged into USB or unplugged: the
numbers and names it gives, what the kernel lets it do (`is`), and whether it is new to this machine. `tw-core` reads
it in `/sys`, which takes no privilege. Nobody knows whose hand it was, so it has no actor.

A `port` event ([ADR 0024](adr/0024-who-waits-on-a-port.md)) says that a program waits for others: its protocol, its address, the
number of the port, and whether it was never seen there on this machine.

A `connection` event ([ADR 0039](adr/0039-who-goes-to-the-internet.md), [ADR 0040](adr/0040-who-goes-to-the-internet-on-windows.md) on Windows) says that a program goes to another machine: its protocol, the address and the port there, what
really runs (`program`: the script, when the actor is an interpreter), and whether it was never seen going out.

A `process` event ([ADR 0027](adr/0027-which-programs-start.md)) says that a program started: its `actor` is what the process ran before, its
target the program, its arguments and its user (`uid`). When it is so, it also has the script an interpreter runs (`script`), `fileless` for a
program that is in no folder, `gained_root` when nothing gave it the right to be root, and the other end of the connection that is its input or its
output (`remote_ip`, `remote_port`). `work` says that it mines or keeps the processor busy ([ADR 0058](adr/0058-mining.md)), and `input` which command gave an
interpreter its program, as in `curl … | sh` ([ADR 0059](adr/0059-pasted-commands.md)).

Events are validated once, when they are decoded in `tw-core` ([ADR 0007](adr/0007-event-schema-implementation-and-bus.md)):

- decoding is strict: unknown fields, duplicate keys and any schema other than `tw.event/1` to
  `tw.event/6` are refused, and each version keeps its own rules, so old journals stay readable;
- every text field has a size limit in bytes (paths 4096, host 253, argv 256 arguments and 32 KiB),
  and text an attacker controls keeps every character, escaped only when displayed;
- sensors truncate argv explicitly: the event then carries `argv_truncated`,
  `argv_original_count` and `argv_original_bytes`, so padding a command line is visible rather
  than a way to hide it;
- the category follows from the target, so the two cannot disagree; only `log`, `file_change`,
  `web_request` and `device` events have no actor, and the types make any other combination impossible.

## Sensor socket

`tw-sensor` sends events to `tw-core` over a Unix socket, `/run/tracewarden/sensor.sock` by
default, in a directory of mode 0750; the socket itself is 0660. A connection starts with the
8-byte preamble `TWSENSR1`, which names the protocol version, then carries one frame per event: a
`u32` length, little-endian, and the event's JSON. The format lives in `tw_schema::framing`, so
both processes share it.

`tw-core` (`tw_core::listener`) checks each peer's uid with `SO_PEERCRED` before reading a byte
and serves at most 4 connections, one thread each. It checks a frame's length against
`MAX_EVENT_JSON_BYTES` before allocating anything, and closes a connection at its first bad
preamble or frame, with a counter per fault. `tw-sensor` (`tw_sensor::client`) queues events in
a buffer bounded in events and in bytes, drops and counts them when it is full, and reconnects
with a backoff from 100 ms to 5 s. A source that can read its events again waits for room
instead, and learns which of them left the buffer. At shutdown `tw-core` stops listening first,
then reads what each sensor already wrote, within 1 s; the sensor resends the one frame a closed
connection interrupted, so a clean restart of `tw-core` loses no event. A crash still can, until
acknowledgements come. Design and limits: [ADR 0009](adr/0009-sensor-socket.md).

`tw-sensor` has seventeen sources today: the system journal (`tw_sensor::journald`), for the records of
the programs that check logins, the files that matter (`tw_sensor::files`), the access logs of web servers
(`tw_sensor::web`), who opens secrets (`tw_sensor::secrets`) and webcams (`tw_sensor::capture`), who waits on a port
(`tw_sensor::ports`), new programs with more rights (`tw_sensor::privileged`), which programs start (`tw_sensor::exec`) and which go to other machines (`tw_sensor::connect`), files turned to
noise (`tw_sensor::writes`, [ADR 0029](adr/0029-files-turned-to-noise.md)), the extensions of the browsers (`tw_sensor::extensions`), the skills of coding assistants (`tw_sensor::skills`), the packages that are installed (`tw_sensor::packages`), whether the firewall is on (`tw_sensor::firewall`), what comes to stand between this machine and the web (`tw_sensor::detour`, [ADR 0060](adr/0060-the-web-diverted.md)), which tools let someone
control this machine (`proc.control`), who keeps the processor busy (`tw_sensor::work`, [ADR 0058](adr/0058-mining.md)), what is typed in PowerShell (`tw_sensor::typed`, [ADR 0059](adr/0059-pasted-commands.md)), and a heartbeat (`tw-sensor.heartbeat`), which rules must ignore. The first runs `journalctl` as a child process
([ADR 0014](adr/0014-authentication-from-journald.md)); the second compares about a hundred files
with what they were, every 10 seconds ([ADR 0017](adr/0017-watching-files.md)); the third follows the logs of nginx and Apache
from file to file as they are renamed, and sends their new lines by the block
([ADR 0018](adr/0018-reading-web-server-logs.md)). All three remember in
`/var/lib/tracewarden-sensor` what `tw-core` already has, and tell the rest after a restart.

## Asking `tw-act`

`tw-act` connects to a socket of `tw-core`, and answers what comes through it, one request at a time. There are three:

- **stop a process**, given by its number and the time it started, with what it did and its part in it: it wrote files, it read a secret, it went out. The answer says whether it was paused or ended, how many of its connections were closed, and
  whether its program was shut out of the network;
- **the network**: is it cut, or cut it. There is no request to give it back.
- **the process of an alert**, which its owner wants stopped, and who asks: it is stopped with what it started, unless it belongs to someone else.

Both ends say version 3 of the format when they meet, and an older one is refused: packages update them together.

## Local API

Interfaces ask `tw-core` over a second Unix socket, `/run/tracewarden/api.sock` by default, mode
0660 in the `[api] group` (default `tracewarden`). The format lives in the `tw-api` crate, shared
by `tw-core` and the CLI, which does not link the daemon. A connection carries the preamble
`TWLOCAL1`, one request frame and one response frame, on the same frames as the sensor socket,
with the length checked before allocation: 4 KiB for a request, 64 KiB for a response. Requests
are decoded strictly; responses accept unknown fields, so an older CLI reads a newer `tw-core`.
There are five requests. `status`, `history` and `story` only read. `cut_network` cuts the network, and nothing here gives it back ([ADR 0051](adr/0051-cutting-the-network.md)). `stop` has the number of
an alert, and stops the program that it is about, with what this one started ([ADR 0061](adr/0061-stopping-a-program-from-its-alert.md)): no process can be named.

`history` gives the last alerts, the latest first, and how many events of each kind came in each 10 minutes of the last two days
([ADR 0026](adr/0026-a-desktop-application.md)). The storage thread keeps them in `history.json` next to the journal, so they outlive
a restart: the 500 last alerts, of which an answer holds as many as fit.

`story` has the number of an alert too, and gives what happened around it: what started its program, and what each did ([ADR 0062](adr/0062-the-story-of-an-alert.md)). `tw_core::story` remembers it for every program, in a bounded memory that no rule reads, and keeps it for the last 100 alerts in
`stories.json`. So that it knows who a process is, `tw-sensor` tells it before the first event about it, with those that started it: a `process` event whose action is `known`.

`tw-core` (`tw_core::api`) checks each peer with `SO_PEERCRED` before reading a byte: root, the
group as primary gid, or a member of the group in the group database. It serves at most 8
connections, 2 s each in total, and counts each kind of malformed request. Socket setup and the
accept loop are shared with the sensor listener (`tw_core::socket`).

If the API cannot start, for example because the group does not exist, `tw-core` runs without
it: it logs the reason at error level and writes it to `api.sock.disabled`, where
`tracewarden status` finds it. Detection and the journal never depend on the status page.

`tracewarden status` prints the version and uptime, the sensor connections, the bus, listener and
login and web counters, the journal head, segment count and last open, the rules with their counters and
those refused, and the latest alerts; `--json` prints the same as JSON. Attacker-chosen text in it,
such as usernames, is always escaped.
It exits with 1 and a message saying what to fix when there is no answer. `tracewarden watch` asks the
same thing every 2 s and prints the alerts that are new, and says so when `tw-core` stops answering. Design and limits:
[ADR 0010](adr/0010-local-status-api.md).

## Desktop application

`app/` is a window for the same answers ([ADR 0026](adr/0026-a-desktop-application.md)). It runs as the user and opens no port. What it changes goes through `tracewarden`, with the password of an administrator, but for cutting the network and for the decoys in the home of the user ([ADR 0056](adr/0056-false-secrets.md)), which need none.

- `app/src-tauri` is a crate with **its own workspace, lock file and `deny.toml`**. It links `tw-cli`, and asks `tw-core` and the machine
  with the same functions as the command line. `commands.rs` holds everything the page may call: `state`, `machine`, `score`, `sheets`,
  and `follow`, which tells it which screen to show when a notification is clicked ([ADR 0045](adr/0045-opening-the-application-from-a-notification.md)).
- `window.rs` keeps one window: another start only gives it the screen that it was asked for.
- `view.rs` says what the page receives. All text is escaped there, as on a terminal.
- `app/src` is the page, in React and TypeScript. `npm run dev` shows it in a browser with an invented machine; `npm run check` types,
  checks and tests it. It is in English, or in French when the session is, and `text.ts` holds every word.
- The tests of Rust write `app/src/fixtures/*.json`, and the page is tested with these files: a name cannot change on one side only.

## Rules

Detection rules are TOML files in format `tw.rule/1`, one per rule, named after its catalogue
ID, under `rules/<domain>/`. `tw-engine` decodes them strictly and checks every condition
against the event schema when a rule is loaded, so a typo is an error naming the file, the line
and the rule, never a rule that silently never fires. A condition tests one field of an event,
named by its JSON path (`target.user`), with `equals`, `in`, `prefix`, `cidr` or `present`;
`[[match]]` conditions must all hold and `[[except]]` conditions exclude. A condition on an
absent field is false, so an absent value never silences a detection. Rules never read log
records or the sensor's own events. Limits (64 KiB per file, 32 conditions, 1024 list items),
the reserved place for windows and sequences (TW-ENG-005) and the reasons:
[ADR 0012](adr/0012-rule-format.md).

`tw-core` reads the tree at `[rules] dir` (default `/etc/tracewarden/rules`) with its rules
loader, once, at start; there is no hot reload. The loader trusts only what root alone can
write: every folder from `/` down to the tree, and in it, is owned by root, not writable by
group or others, and never a symbolic link; every file is opened without following links or
blocking and checked on the open descriptor before it is read. A file that fails is skipped and
the others load; a folder that fails means no rule loads. Loading never fails as a whole: the
result lists what was refused and why, for the TW-SELF-009 alert. Each rule keeps the SHA-256
of its file: [ADR 0013](adr/0013-rules-loading-and-alerts.md).

## Event bus

A log event that reports an attempt to log in is followed by the authentication events read from
it (`tw_core::auth`, [ADR 0014](adr/0014-authentication-from-journald.md)). The records of the event log of Windows go the same way
(`tw_core::winlog`, [ADR 0032](adr/0032-event-log-of-windows.md)), except that they are not published themselves: there are too many.

Inside `tw-core`, decoded events go through an in-process bus to every subscriber (the engine,
storage). Each subscriber has its own bounded queue; publishing never waits, and an event that
does not fit in a full queue is dropped for that subscriber only. Published, delivered and
dropped counters are kept per subscriber and feed the "events dropped" self-protection alert.

## Detection engine

An engine thread (`tw_core::engine`) runs the rules loaded at start from the root-owned rules
folder on every event of the bus, reading the clock once per event. What the rules report becomes
alerts in format `tw.alert/1`: detections, and the TW-SELF alerts for refused rule files,
dropped keys and events the engine missed. A rule raises at most 20 alerts a minute and all rules
together 200; those held back are counted in a later alert. Each alert is one escaped warn line in the log, then
goes over a bounded channel to the storage thread, which writes it to the journal, or keeps it
(up to 8 MiB) and tries again while the disk is full; one that is lost is reported. Design:
[ADR 0013](adr/0013-rules-loading-and-alerts.md).

## Storage

| Data | Storage | Default retention |
| --- | --- | --- |
| Raw events | Append-only journal, hash-chained segments (compression planned) | 30 days |
| Alerts, incidents, state | SQLite in WAL mode | 1 year |
| Provenance graph | In memory over a sliding window, snapshots on disk | 7 days in detail, incidents kept |
| Hunting and history | DuckDB over Parquet exports | On demand |

### Event journal

A storage subscriber thread (`tw_core::storage`) owns the journal (`tw_core::journal`) and
appends every event of the bus and every alert of the engine to it, in order. Each record holds
the hash of the one before it, so editing, deleting or reordering an entry breaks the chain, and
`verify` names the first break.
Between events the thread syncs to disk (every 1 000 records or 1 s) and prunes expired segments
behind a prune marker that keeps the chain anchored. On start, a torn end left by a power cut is
cut and reported as a crash; tampering with the newest segment moves the whole chain to
`quarantine/` and starts a new one whose first record says why. `Journal::head` and
`verify_against` let an anchor kept elsewhere detect a cut tail or a rewritten chain. Design and
limits: [ADR 0008](adr/0008-hash-chained-event-journal.md).

## Modules

Each catalogue feature is a module implementing one of four traits: `Sensor`, `Detector`,
`Responder`, `Auditor`. Modules are compiled in and enabled in the configuration. Community
detectors may later run as sandboxed WebAssembly plugins.

## Profiles and architecture plans

A profile is a declarative file that enables modules and rules and sets their parameters; it can
never run code. The effective configuration has two layers: the chosen or imported profile, then
local overrides on top. Every component stays editable after an import, `tracewarden profile diff`
shows local changes, and a new profile version applies without overwriting them.

An architecture plan describes several machines (PC, server, Proxmox host, router) and the profile
of each. Shared profiles and plans will live in a separate hub repository, reviewed and tested in
CI. Imports show the changes and run in dry-run first; sensitive changes (allowlist entries,
disabled sensors, enabled blocking) need explicit confirmation.

## Windows

What differs between the systems is in `tw-os`: local sockets, access lists, where things are. `tw-core` and everything above it are the same code on
both, and CI tests them on both ([ADR 0031](adr/0031-windows.md)). The sources of `tw-sensor`, and how `tw-act` stops a program or cuts the network, depend on the system:
on Windows, the event log, the homes, the webcam ([ADR 0032](adr/0032-event-log-of-windows.md), [ADR 0034](adr/0034-homes-of-windows.md)), and ending instead of pausing
([ADR 0035](adr/0035-ending-ransomware-on-windows.md)). No kernel driver: Windows only loads kernel drivers signed through
Microsoft's portal, which requires an EV code-signing certificate.

## Performance budget

Targets measured in CI from phase P2:

| Measure | Idle | Heavy load (compilation) |
| --- | --- | --- |
| CPU | under 1 % | under 5 % |
| Memory | under 150 MB | under 300 MB |
| Disk (compressed events) | under 200 MB per day | same |
| Delay from action to alert | under 1 s | under 3 s |

## Configuration

TOML in `/etc/tracewarden/config.toml` plus a `conf.d/` directory, defaults that work without
any change, and `tracewarden config check` to validate before a restart.

Today `tw-core` reads one strict file (`--config PATH`, a missing file means the defaults, an
unknown key is an error) with `[sensor] socket`, `allowed_uid`, `[journal] dir`, `[api] socket`,
`group` and `[rules] dir`. `tracewarden status` takes `--socket` and `--json`. `tw-sensor`
reads no configuration file: it takes flags (`--socket`, `--state-dir`, `--no-journald`, `--no-files`,
`--no-web`, `--web-log`,
`--heartbeat-secs`), and one file, the list of what was approved, which only root can write: the root process parses nothing else. Both log to stderr, one
line per entry, with control characters in logged values escaped.
