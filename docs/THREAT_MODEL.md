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
2. **`tw-sensor` to `tw-core`**: Unix socket. `tw-core` treats every event as untrusted input.
3. **`tw-core` to `tw-act`**: signed requests for a closed list of actions.
4. **Users to `tw-core`**: local API on a Unix socket restricted to the `tracewarden` group.
5. **Outside world to Tracewarden**: rules, profiles and updates, only when the user enables them.

## Threats and mitigations

| Threat | Mitigation |
| --- | --- |
| A forged log line or malformed packet exploits a parser | Parsers run in unprivileged `tw-core`; Rust; size limits; continuous fuzzing |
| An attacker who already has root blinds the agent | Cannot be fully prevented from inside the host. Detected (`TW-SELF-006`); the hash-chained journal reveals deleted, edited or reordered entries, but root can rewrite the whole chain or cut its end, which only an anchor kept off the host detects (`verify_against`, ADR 0008); an external heartbeat flags a silent agent; hypervisor monitoring (P5) gives an outside view |
| An intruder edits or deletes journal entries to hide their tracks | Hash chain across records and segment headers: `verify` names the first break; a tampered newest segment is quarantined, never cut, and logged at error level; retention removes segments only behind a prune marker and never past a segment that does not verify; files 0600 in a 0700 directory |
| A power cut leaves a half-written journal | Only an incomplete last record or a zero-filled tail counts as a crash; it is cut and reported, never silently. A complete record with a wrong hash is tampering |
| Malicious rules or updates | Signatures checked before loading; refused on failure |
| Abuse of `tw-act` to run actions | Closed list of actions, requests signed with a local key, rate limits, allowlist that rules cannot override |
| Unauthorised access to the API | Unix socket restricted to the `tracewarden` group; no network port by default |
| Leak of collected data | Files readable by the `tracewarden` user only; secrets masked at ingestion; optional encryption at rest |
| Compromised dependency | Few dependencies, `cargo-deny` and advisories in CI, reviewed updates, committed `Cargo.lock` |
| Event flooding to saturate the agent | Bounded queues, priorities, sampling, explicit alert when events are dropped |
| Trapped shared profile (disabled detection, attacker IP allowlisted) | Declarative profiles without code, signed, preview and dry-run before applying, explicit confirmation of sensitive changes |

## Code rules that follow

- `unsafe` is forbidden by workspace lints, except in `tw-ebpf` and `tw-common`; every remaining
  `unsafe` block has a `// SAFETY:` comment.
- No `unwrap()` or `expect()` outside tests.
- No outbound network request without an explicit configuration option.
- Vulnerabilities are reported privately, see [SECURITY.md](../SECURITY.md).
