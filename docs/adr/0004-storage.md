# 0004. Journal, SQLite and DuckDB for storage

- Status: Accepted
- Date: 2026-12-05

## Context

Tracewarden stores many raw events, fewer alerts and incidents, and must answer historical
questions ("what did this process do between 14:02 and 14:10?"). It must install with nothing
else to run, and tampering with stored events must be visible.

## Decision

- Raw events: an append-only journal in compressed segments, each entry hash-chained to the previous one.
- Alerts, incidents and state: SQLite in WAL mode.
- Provenance graph: in memory over a sliding window, with snapshots on disk.
- Hunting and history: DuckDB queries over Parquet exports, on demand.

Default retention: 30 days of events, 1 year of alerts.

## Consequences

- No external service to install or secure.
- Deleting or editing a journal entry breaks the chain and is detected.
- Three storage technologies to maintain; to revisit if one of them proves unnecessary.

## Alternatives considered

- **PostgreSQL or Elasticsearch**: powerful, but a separate service is too heavy for one machine.
- **SQLite for everything**: simple, but not designed for high-volume append-only event streams
  or analytical queries over weeks of data.
