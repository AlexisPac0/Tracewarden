# 0001. Rust and Aya for the agent and the eBPF programs

- Status: Accepted
- Date: 2026-12-05

## Context

Part of Tracewarden runs as root and parses data controlled by attackers. A memory-safety bug
there means a full compromise. The agent also needs eBPF, low overhead and a single binary that
is easy to install.

## Decision

Write the whole agent in Rust (edition 2024), including the eBPF programs, using the Aya library
(`aya` in userspace, `aya-ebpf` in the kernel side). C stays possible for a hook Aya does not
support well, through libbpf.

## Consequences

- Memory safety in every privileged and parsing path.
- One language and one toolchain; Aya needs no C toolchain or kernel headers for the userspace side.
- eBPF programs need `bpf-linker` and, for now, possibly a nightly toolchain: tracked as an open question.
- Kunai, an existing Rust + Aya sensor, is a reference to study.

## Alternatives considered

- **Go** (used by Falco plugins, Tetragon, CrowdSec): garbage collector, weaker fit for `no_std` eBPF code.
- **C with libbpf**: mature, but no memory safety in the userspace parsers.
