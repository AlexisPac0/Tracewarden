# Architecture

Tracewarden runs as three processes split by privilege level and linked by a single event bus.
Everything that parses or analyses data an attacker may control runs without privileges,
on the model of OpenSSH's privilege separation. Decisions behind this design are recorded in
[docs/adr](adr/).

## The three processes

| Process | Privileges | Role |
| --- | --- | --- |
| `tw-sensor` | root, reduced to what is needed (CAP_BPF, CAP_PERFMON) after loading | Loads eBPF programs, reads journald, fanotify, udev and network sources, normalises events and sends them to `tw-core`. Little logic, little code. |
| `tw-core` | Dedicated `tracewarden` user, no privileges | Event bus, rule engine, correlation, provenance graph, storage, local API, learning sheets. Most of the code. |
| `tw-act` | root, closed list of actions | Bans, stops or suspends processes, quarantines files, snapshots VMs, only on requests signed by `tw-core`, and logs every action. Small enough to be audited line by line. |

Interfaces (CLI, terminal UI, web dashboard) only talk to the `tw-core` API, over a Unix socket
restricted to the `tracewarden` group. No network port is open by default. The audit-only mode
reuses the engine and the checks in a single process, without any daemon.

## Life of an event

1. An eBPF probe sees a system call (for example `execve`) and already filters noise in the kernel.
2. The event goes through a ring buffer to `tw-sensor`.
3. `tw-sensor` enriches it (path, user, container, parent process) and normalises it.
4. `tw-core` appends it to the journal, updates the provenance graph and evaluates the rules.
5. An alert is correlated with earlier ones and gets a confidence score, its ATT&CK technique and its learning sheet.
6. If a response is configured, `tw-core` sends a signed request to `tw-act`, or only simulates it when the rule is in dry-run mode.
7. The notification goes out and the alert shows in the interfaces.

## Event schema

One versioned format for every source, inspired by OCSF so events can be exported to other tools
([ADR 0003](adr/0003-event-schema.md)). Simplified example:

```json
{
  "schema": "tw.event/1",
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

## Storage

| Data | Storage | Default retention |
| --- | --- | --- |
| Raw events | Append-only journal, compressed segments, hash-chained | 30 days |
| Alerts, incidents, state | SQLite in WAL mode | 1 year |
| Provenance graph | In memory over a sliding window, snapshots on disk | 7 days in detail, incidents kept |
| Hunting and history | DuckDB over Parquet exports | On demand |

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

Only `tw-sensor` and `tw-act` depend on the OS. Windows gets `tw-sensor-win` (ETW, event log,
Sysmon when present) and `tw-act-win` (Windows Firewall, process control); `tw-core` and everything
above it stay the same. No kernel driver: Windows only loads kernel drivers signed through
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
