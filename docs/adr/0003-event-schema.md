# 0003. One versioned event schema, `tw.event/1`

- Status: Accepted
- Date: 2026-12-05

## Context

Events come from eBPF probes, journald, fanotify, udev, network capture and, later, Windows ETW.
Rules, the provenance graph, storage and exports need one shape for all of them.

## Decision

Every source normalises its output into one schema, identified as `tw.event/<n>`, inspired by
OCSF (Open Cybersecurity Schema Framework). Each event has an ID (ULID), a time, a host, a source,
a category and an action, an actor, a target, an optional container, and `caused_by`, the ID of
the event that caused it. The schema version lives in `tw-schema` and any breaking change bumps
it and gets a new ADR.

## Consequences

- Rules are written once for every source.
- `caused_by` makes the provenance graph possible without a separate data model.
- Export to OCSF or ECS is a mapping, not a rewrite.
- Every sensor must fill `caused_by` when it can, which costs some bookkeeping in `tw-sensor`.

## Alternatives considered

- **OCSF as is**: very large, made for SIEM pipelines; we keep it as an export target.
- **ECS (Elastic Common Schema)**: same remark, tied to the Elastic ecosystem.
- **One format per source**: every rule would need to know every source.
