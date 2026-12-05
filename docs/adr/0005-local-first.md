# 0005. Local first, connected features opt-in, no telemetry

- Status: Accepted
- Date: 2026-12-05

## Context

A security tool that talks to the Internet on its own is both an attack surface and a privacy
leak. Some connected features are still useful: public blocklists, reputation lookups,
breached-password checks, notifications, rule updates.

## Decision

- Everything works offline. An offline rule bundle covers air-gapped machines.
- Each connected feature is off by default and enabled on its own in the configuration.
- No telemetry of any kind, now or later.
- AI features are optional and local only (for example through Ollama); no event is sent to a remote model.
- Multi-host support uses a self-hosted server; the project never runs a cloud service.

## Consequences

- Users can audit exactly what leaves the machine.
- No usage statistics: adoption must be measured another way (stars, issues, downloads).
- Rule and blocklist updates need signatures, since the user pulls them explicitly.

## Alternatives considered

- **Opt-out telemetry**: helpful for development, unacceptable for a security tool.
- **Cloud console**: convenient, but a service to run, pay for and secure.
