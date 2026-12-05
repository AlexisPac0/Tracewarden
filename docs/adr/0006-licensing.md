# 0006. Apache-2.0 OR MIT, eBPF under GPL-2.0 OR MIT

- Status: Accepted
- Date: 2026-12-05

## Context

The project should be reusable by as many people as possible. The Linux kernel refuses eBPF
programs that call GPL-only helpers unless they declare a GPL-compatible license, and some program
types (LSM) must be GPL-compatible in every case.

## Decision

- Userspace code: dual license, Apache-2.0 or MIT at the user's option (the usual Rust convention).
- eBPF programs (`crates/tw-ebpf`): dual license, GPL-2.0 or MIT.
- Rules imported from Sigma keep their original license (Detection Rule License) and credit their authors.
- Learning sheets in `learn/`: CC BY 4.0.

## Consequences

- Anyone can reuse the userspace code, including in proprietary software.
- The eBPF programs load with every helper available.
- Forks may stay closed; accepted in exchange for maximum reuse.

## Alternatives considered

- **GPL-3.0 for the userspace code** (as Kunai does): keeps every fork open, but limits reuse
  of the code in other projects.
