# 0002. Three processes split by privilege

- Status: Accepted
- Date: 2026-12-05

## Context

Loading eBPF programs and changing the firewall need root. Parsing logs, packets and events, which
attackers control, is where bugs are most likely. Running everything in one root process would
turn any parser bug into root.

## Decision

Split the agent into three processes:

- `tw-sensor` (root, reduced capabilities): collects and normalises events, minimal logic;
- `tw-core` (dedicated unprivileged user): parsing, engine, graph, storage, API;
- `tw-act` (root): executes a closed list of actions on requests signed by `tw-core`.

They talk over Unix sockets. Interfaces only talk to `tw-core`.

## Consequences

- A bug in the engine or a parser does not give root.
- `tw-sensor` and `tw-act` must stay small and get the most careful review.
- IPC adds a little latency and a protocol to version.
- On Windows the same split maps to two services and one unprivileged service account.

## Alternatives considered

- **Single root daemon**: simpler, but every bug is a root bug.
- **Two processes (privileged collector + unprivileged core doing actions through sudo rules)**:
  hard to restrict precisely, and harder to audit than a closed list of actions.
