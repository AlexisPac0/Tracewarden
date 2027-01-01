# Threat model

A security agent that runs as root is a prime target: a flaw in it hands over the whole machine.
This document lists what Tracewarden protects, where its trust boundaries are, and how each
threat is handled. Update it with every new sensor, action or input format.

## Assets

- The integrity of the host Tracewarden protects.
- The collected events, which can contain file names, commands and sometimes secrets.
- Tracewarden's own detection: an attacker wants it blind, silent or lying.

## Trust boundaries

1. **Kernel to `tw-sensor`**: events come from eBPF programs and system sources. Their content
   (paths, command lines, log lines) is attacker-controlled.
2. **`tw-sensor` to `tw-core`**: Unix socket. `tw-core` treats every event as untrusted input,
   and accepts only the uid set in its configuration (ADR 0009).
3. **`tw-core` to `tw-act`**: a closed list of requests, on a socket that `tw-act` connects to; the kernel says who holds it (ADR 0030). On Windows, the access list of its folder says who could have made it (ADR 0035).
4. **Users to `tw-core`**: local API on a Unix socket restricted to root and the configured
   group (`tracewarden` by default). Requests are untrusted input. All only read (ADR 0010),
   but one: whoever may ask can cut the network, and not give it back (ADR 0051).
5. **Outside world to Tracewarden**: rules, profiles and updates, only when the user enables them.

On Windows, the first three are the event log, whose records are attacker-controlled text too, and sockets whose access lists say who may connect
([ADR 0031](adr/0031-windows.md), [ADR 0033](adr/0033-services-of-windows.md)).

## Threats and mitigations

| Threat | Mitigation |
| --- | --- |
| A forged log line or malformed packet exploits a parser | Parsers run in unprivileged `tw-core`; Rust; size limits; continuous fuzzing |
| A forged log line makes up, hides or misattributes a login | Only a few programs are believed, by the fields journald sets itself (`_EXE`, `_TRANSPORT`, `_UID`), never by the text; the source address is read where the attacker cannot write, and dropped rather than guessed when that is not possible (ADR 0014) |
| A flood of attempts, or a stopped agent, hides a login | The journald source never drops a record: it waits, and resumes where it stopped, even after a restart (ADR 0014). It still depends on what journald keeps |
| The unprivileged `tw-core`, taken over, has `tw-sensor` write to a file of root | The sensor keeps its state in a directory of its own, and refuses to start if anyone else can change it or a directory above it (ADR 0014) |
| A user plants a link, a pipe or a mount in their home, to have `tw-sensor` read a file of root or wait for ever | Paths in homes are opened with `openat2`, which follows no link and stays in the home and on its file system; only ordinary files are read, up to 8 MiB; only hashes leave the sensor (ADR 0017) |
| Someone who may write in the folder of a web log has `tw-sensor` send a file of root to the journal | A log is opened without following a link, and only if it is an ordinary file (ADR 0018). The hard links of others' files are refused by the kernel (`fs.protected_hardlinks`) |
| A request forges a line of the web log, or hides behind its length | The address, the time and the status are read where the client cannot write; a line too long is cut, not dropped (ADR 0018) |
| A flood of requests fills the disk, or hides an attack among others | Only refused or suspicious requests are kept, 120 a minute for one address and one sign; each sign has its own budget, and so has what was served; `status` counts what was held back (ADR 0018) |
| A program hides who it is when it opens a password | The kernel holds it until it is known; the file it runs is compared with the one at the path it says, so a mount namespace of its own does not help (ADR 0022). A library slipped into the browser does |
| A thief tells the decoys from the real files | It has to open them, and that is told: the mark is in what they hold, not in their name or beside them. One that runs as the user can ask `tracewarden decoys` where they are (ADR 0056) |
| Someone who writes in a home makes thousands of false decoys | They only add places where they are told. Five names are looked for in 256 folders at most, and nothing larger than 4 KB is read (ADR 0056) |
| A booby-trapped project keeps its script where honest ones are, or writes its command whole in the settings | Not told when it runs: an alert for each hook would hide the others. What it then does is: who reads passwords and tokens, and who takes them away (ADR 0057) |
| A program makes a certificate to have `tw-sensor` or `tw-core` fail when they read it | The sensor does not read it: it sends its first 3 KB. `tw-core`, without rights, only looks for its name and one limit, in safe Rust, whatever the bytes are (ADR 0060) |
| A false root certificate takes the name of a known antivirus | Its name is shown as the one it gives itself, with the command that added it. Nothing is verified (ADR 0060) |
| People type passwords in PowerShell, and `tw-sensor` looks at what is typed there | Only a line that fetches and runs something, or that hides what it does, leaves it. The others are in no event, no log and no journal (ADR 0059). `--no-typed` turns it off |
| An intruder goes back to the simulation, so that nothing is stopped any more | Only an administrator writes the choice, after a password in a window of the desktop, or UAC. On Linux, each change is TW-SELF-013. The application shows since when it is so (ADR 0066) |
| Someone puts a false list of malicious packages in place of ours | It is only compared: nothing is removed because of it. It comes over `https`, and one that was cut or emptied is refused. Whoever controls this repository could change Tracewarden itself (ADR 0065) |
| A package is malicious, and no list has it yet | Told when what it runs at its installation is hidden or fetched (ADR 0070). Otherwise, what it does is, as for any program: who reads tokens, and who sends them |
| A program of the user puts a list of its own in their home, or removes the one that is there | It can have an honest package told, or a bad one not told by this. It could as well change the packages themselves (ADR 0070) |
| A thief comes as a false copy of a known program, that its victim downloads | Told the first time that it runs, with the site that it comes from (ADR 0064). Not whether it is bad: its owner knows whether they wanted it. On Windows, one that has a valid signature is not told, and thieves buy some |
| A page or a file tells a coding assistant to read a key, and it does | Told, with the assistant and the command that it used (ADR 0069). Not a secret that Tracewarden does not know, such as `.env`, nor an assistant inside an editor |
| A false skill has a coding assistant run a hidden program | Told when it is written, and when something of it runs (ADR 0067). An order in plain words is not: what the assistant then reads and sends is, as for any program |
| A skill is made to have `tw-sensor` or `tw-core` fail when they read it | The sensor sends its files as they are, with a limit on each and on all of them, and follows no link. `tw-core`, without rights, looks for a few shapes in safe Rust (ADR 0067) |
| A pasted command is written in a way that is not known, or runs inside the open shell | Not told. What it brings in is, by what it does: who reads passwords, who sends them, what starts by itself (ADR 0059) |
| A miner hides its name, its settings and how much it takes | On Linux, the memory that Monero needs is told whatever the name, as soon as it takes one processor for three minutes. One that takes less, or that stops when somebody looks, is not told (ADR 0058) |
| A spy films or listens through PipeWire, where the kernel only sees PipeWire | `tracewarden` asks PipeWire from the session of the user (ADR 0023). A program that runs as the user can stop it, or give the number of a real browser to the PulseAudio side: this finds the ordinary spy, not one written against Tracewarden |
| A program listens to the keyboard, or records the screen | On Linux the kernel names who opens a keyboard, and PipeWire who receives the screen, to the session of the user; on Windows, two sources of events do (ADR 0048). With X11, and with older ways on Windows, nothing says it |
| `tw-sensor`, taken over, listens to the keyboard | It could: systemd has to let it read the inputs for the kernel to tell it who opens one (ADR 0048). It holds them without opening them, and has no network |
| On Windows, someone ends the trace that says who listens | It is looked at every two minutes, started again, and written in the log of the sensor (ADR 0048) |
| A program approves itself, so that its alerts stop | Only an administrator writes the list, after a password in a window of the desktop, or UAC. On Linux, each change is TW-SELF-012. `tw-core` refuses a list that others can write (ADR 0049) |
| A program that was approved is replaced by another one | Its SHA-256 is no longer the same: the alert comes back. Where only an administrator can write, they could already do anything (ADR 0049) |
| A thief runs what was approved, and has it do something else | Not stopped: Python runs what its settings say before the script. This is why no script can be approved for passwords, nor an interpreter as a whole (ADR 0049) |
| An intruder who was root leaves a program that gives root back | New ones are found within 30 seconds in the usual folders, 4 hours elsewhere (ADR 0025). What was there before Tracewarden is taken as normal, until `tracewarden hunt` is asked, which tells those of no package (ADR 0041) |
| A backdoor waits for its owner on a port | Each program is told the first time it waits there, and the port that no program holds too (ADR 0024). One that calls out is seen when it does (ADR 0039), and one that reads every packet when `tracewarden hunt` is asked (ADR 0041) |
| A user sets a trap in their home for `tracewarden hunt`, which root runs | Each file is held, and opened only if it is an ordinary one: a link to a device opens nothing, and one that leads out of the root of another disk does not. At most 1 MB of a file and 2,000 files of a folder are read, and what is left out is said (ADR 0041). On Windows, a path that leads to another machine is not opened, by a link either: Windows would connect to it, and give it a proof of who we are that helps to find the password (ADR 0042) |
| `tw-sensor` hangs, and programs that open a password wait for ever | One thread only answers, and reads nothing but `/proc`; the process ends if it stops answering, and systemd ends it within 10 seconds if it is frozen; the kernel then lets everyone through (ADR 0022) |
| `tw-sensor`, taken over, reads any file, or the memory of any program | It can: that is what watching `/etc/shadow` and homes takes, and knowing which program opens a password (`CAP_SYS_PTRACE`, ADR 0022). `CAP_SYS_ADMIN`, `CAP_BPF` and `CAP_PERFMON` are given up at the start, before anything is read; `ptrace` and its like are refused by the filter of system calls. It parses nothing it reads (of a file that was written, it counts the bytes and compares the start with a list, ADR 0029), writes only to its own directory, and has no network (systemd unit) |
| An attacker who already has root blinds the agent | Cannot be fully prevented from inside the host. Detected (`TW-SELF-006`); the hash-chained journal reveals deleted, edited or reordered entries, but root can rewrite the whole chain or cut its end, which only an anchor kept off the host detects (`verify_against`, ADR 0008); an external heartbeat flags a silent agent; hypervisor monitoring (P5) gives an outside view |
| An intruder edits or deletes journal entries to hide their tracks | Hash chain across records and segment headers: `verify` names the first break; a tampered newest segment is quarantined, never cut, and logged at error level; retention removes segments only behind a prune marker and never past a segment that does not verify; files 0600 in a 0700 directory |
| An attacker writes log text or a username that is not valid UTF-8, so a lossy conversion merges it with other text or makes it look like other text | Log records and usernames are kept byte for byte (`RawText`), written as an array of byte values when they are not UTF-8, with one spelling per value (ADR 0011) |
| An attacker sends huge usernames to bloat events, or to escape counting | A username is cut at 1 KiB, never refused, and keeps its original length (`user_original_bytes`), so the attempt is still counted and the padding is visible |
| An attacker spells an IPv4 address as IPv4-mapped IPv6 to split their failed attempts between two addresses | The constructor turns the mapped form into plain IPv4; decoding refuses the mapped spelling, so a stored event has one |
| A schema change makes an older journal look tampered with, or unreadable | The chain covers each record's bytes as stored, never an event encoded again; a journal written by the last `tw.event/1` build is a test fixture every build must verify, read and append to |
| A local process impersonates the sensor to inject fake events | Socket in a 0750 directory, socket 0660; the peer's uid, read with `SO_PEERCRED` and set by the kernel at connect, must be the configured one, checked before a byte is read; refusals are counted and logged |
| A compromised or buggy sensor sends hostile frames | Frame length checked against `MAX_EVENT_JSON_BYTES` before any allocation; a bad preamble, an empty, oversized or truncated frame, or an invalid event closes the connection and is counted; at most 4 connections, 5 s to send the preamble |
| Attacker text in a logged field (path, argv, a refused key) forges a log line or drives the reader's terminal | Every control character, line separator and bidirectional control is escaped as a visible `\u{..}`, backslashes are doubled, and values with a space, `=` or quote are quoted; one entry is always one line |
| A peer that never closes its side holds up `tw-core`'s shutdown and the final journal sync | At stop, connections are read for at most 1 s (`DRAIN_DEADLINE`) with the usual frame checks; a connection cut then is logged and counted |
| An attacker restarts or crashes `tw-core` to make events vanish | A clean restart loses none: `tw-core` stops listening first and reads what was already sent, and the sensor resends the frame being written, once, never duplicated. A crash loses the frames in `tw-core`'s socket buffer; acknowledgements are the planned fix (ADR 0009). The restart itself is logged by both sides |
| `tw-core` stalls or stops, and the root sensor grows until the host runs out of memory | Sensor queue bounded in events and in bytes; when full, events are dropped and counted, never buffered without limit; reconnection with backoff |
| A wrong socket path makes root change a system directory (for example `/tmp/sensor.sock`) | `tw-core` only sets the mode of a directory it creates; an existing one must already be its own and 0750 or tighter, or it refuses to start |
| A power cut leaves a half-written journal | Only an incomplete last record or a zero-filled tail counts as a crash; it is cut and reported, never silently. A complete record with a wrong hash is tampering |
| Malicious rules or updates | Signatures checked before loading; refused on failure |
| A device lies about what it is | What it can do is read from the kernel, not from the names and numbers it gives, which an unprivileged process reads and nothing interprets (ADR 0020). A copy of a device already known is not told as new. On Windows, the same comes from the classes of the drivers (ADR 0036) |
| An attacker has someone else banned, or the owner locked out | Private addresses, those in `[bans] allow` and those a key logged in from are never banned; bans are simulated first, and show the logins they would have locked out (ADR 0019). A web server that believes `X-Forwarded-For` from anyone still lets a client choose the address: the learning sheet says so |
| A program goes out under the name of another | An interpreter is told with its script, as the kernel gave it when it started; for one that ran before the sensor, `/proc` can lie. A known program whose file is replaced passes for it (ADR 0039). On Windows, a program that empties one of the system and hides in it is seen if that one never goes out (ADR 0040) |
| On Windows, a user changes a program, a rule or the state of Tracewarden | Only administrators write in its folders, which belong to their group and not to whoever installed; `tw-core` and `tw-sensor` check the access lists when they start (ADR 0031) |
| On Windows, a command is written to look harmless, or its end is hidden behind spaces | `tw-core` undoes the case, `^`, quotes and base 64 before it looks; a record too long keeps the start of each field once the spaces are gone (ADR 0032). A new disguise is not seen |
| On Windows, a user has `tw-sensor` act on a file elsewhere, by a link in their home | No link is followed when the homes are looked through. One put there just after would only have an audit rule added to its target, which reveals nothing and changes no right; of a file that is read, the first bytes are counted and nothing leaves (ADR 0034) |
| On Windows, an intruder empties the event log, or stops the sensor for a while | The emptying is a record of its own, and an alert (`TW-WIN-004`); what was written while the sensor was stopped is read when it starts again (ADR 0032) |
| On Windows, the text of an alert becomes a command or markup in a notification | It is given to PowerShell in its environment, and put in the notification as text; the script never changes |
| Abuse of `tw-act` to run actions | It waits for nobody: it connects to the socket of `tw-core`, and obeys only the user who owns its folder. Two requests: stop a process, and cut the network. The first 16 times a minute, never outside the sessions of users but for the tools of a list that it has itself (ADR 0052), nor what they live by, whatever is asked (ADR 0030, ADR 0050). A restart, or an administrator, undoes the second (ADR 0051) |
| Someone who may only read the status cuts the network, again and again | It is a record in the journal each time, and an administrator gives it back without any of our services. Who runs as the user can already turn off the Wi-Fi (ADR 0051) |
| A thief gives itself the network back | Only root or an administrator can: polkit asks for a password on Linux, account control and a box of ours on Windows (ADR 0051) |
| A trap has an honest program of the user stopped as a thief of passwords | It has to have opened the passwords itself, or what it started has to: a file cannot be made to look like it. On Linux it is paused, and goes on with one command. Simulated by default (ADR 0050) |
| A file of a browser is written to attack whoever reads it | `tw-sensor` sends it without reading it, 8 MiB at most; `tw-core`, which has no rights, reads it strictly, and gives up at the first thing that no browser writes (ADR 0053) |
| A user puts a link in the place of such a file, to have a file of someone else read | No link is followed in a home, on either system, and what `tw-core` cannot read as the file of a browser goes nowhere (ADR 0053) |
| The firewall is turned off before the rest | It is told at once with the command, or within half a minute if it was done another way, and after a restart too. Rules emptied by a program that talks to the kernel of Linux are not seen (ADR 0054) |
| Someone on the phone has the user install a tool, then allow it | The tool is stopped before it shows a code. Allowing it takes the password of an administrator, and a question that says that this is a scam. Whoever says yes all the same is not protected (ADR 0052) |
| A remote control tool is renamed, or changed | Renamed, it is still known on Windows by what its maker wrote in it, not on Linux. Changed, it is not (ADR 0052) |
| A program takes the name of an allowed tool | It gains nothing: only the events about controlling this machine are allowed to that name, and the others see it as before (ADR 0052) |
| On Windows, someone has a program of the user ended | It has to have changed two of the user's own files into noise, under its own number; the process is held while it is checked; simulated by default. Who can run code inside a program can also end it (ADR 0035) |
| Unauthorised access to the API | Unix socket 0660 in the configured group, in a 0750 directory; `tw-core` checks each peer again with `SO_PEERCRED` before reading a byte (root, primary gid, or a listed member: the database can lag behind a peer's real groups, ADR 0010); refusals are counted and logged; no request changes anything, but the one that cuts the network; no network port by default |
| A local client sends hostile requests to the API | Length checked before allocation (4 KiB), strict decoding, one request per connection, 2 s per connection in total, at most 8 at once; each fault closes the connection and is counted |
| A misconfigured API group switches off detection | `tw-core` starts without the API instead, logs the reason at error level and records it for `tracewarden status`; the reason file is only written in a private directory of its own, never through a link |
| Text from `tw-core` or the reason file drives the terminal of the user running `tracewarden status` | Control characters in every printed string are escaped; the reason file is read up to 1 KiB |
| Leak of collected data | Files readable by the `tracewarden` user only; secrets masked at ingestion; optional encryption at rest |
| Compromised dependency | Few dependencies, `cargo-deny` and advisories in CI, reviewed updates, committed `Cargo.lock` |
| Event flooding to saturate the agent | Bounded queues, priorities, sampling, explicit alert when events are dropped |
| Trapped shared profile (disabled detection, attacker IP allowlisted) | Declarative profiles without code, signed, preview and dry-run before applying, explicit confirmation of sensitive changes |

## Code rules that follow

- `unsafe` is forbidden by workspace lints, except in `tw-common`; every remaining `unsafe` block has a `// SAFETY:`
  comment. What runs in the kernel is in C, and the kernel refuses to load it if it could read or write out of bounds
  (ADR 0027).
- No `unwrap()` or `expect()` outside tests.
- No outbound network request without an explicit option. There is one, the public list of malicious packages: `tracewarden packages --update` downloads it once (ADR 0065), and `--daily on` each day, from the session of the user (ADR 0070).
- Vulnerabilities are reported privately, see [SECURITY.md](../SECURITY.md).
