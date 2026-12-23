# Tracewarden

Open-source, local-first defense agent for Linux (Windows later), written in Rust (eBPF via Aya).
Every feature has a catalogue ID like TW-EXE-002; issues, branches and rules reference it.
Feature overview: docs/FEATURES.md. Design: docs/ARCHITECTURE.md. Threats: docs/THREAT_MODEL.md.

## Architecture (read docs/ARCHITECTURE.md before changing it)
- tw-sensor: privileged; loads eBPF and collects events. Keep it small.
- tw-core: unprivileged; event bus, engine, storage, API. Most code lives here.
- tw-act: privileged; closed list of actions, signed requests only.
- tw-engine, tw-audit, tw-program, tw-schema: libraries, testable without privileges.
- Never move parsing or analysis into a privileged process.

## Commands
- Build: `cargo xtask build` (eBPF first from P2, then userspace)
- Unit tests: `cargo nextest run --workspace` (or `cargo test --workspace`)
- Rule tests: `cargo xtask test-rules`
- Kernel tests: `cargo xtask vm-test` (runs in a VM, never on the host)
- Lint: `cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings`

## Rules
- English everywhere: code, comments, commit messages, docs in the repo.
- Conventional Commits: `type(scope): description`, subject under 72 characters;
  scope = crate name without `tw-`, or rules, learn, docs, ci, deps.
- Never add Co-Authored-By, "Generated with" or Claude-Session lines to commits or PRs.
- Never commit to main. Branch name: `<type>/<TW-ID>-<slug>`. Never push.
- PRs are rebase-merged: every commit lands on main. Each commit builds and passes its tests;
  fold any commit that fixes another of the same branch into it before a push
  (`git commit --fixup`, then `git rebase -i --autosquash origin/main`).
- PR titles are Conventional Commits (CI checks them). Past ~400 changed lines outside tests,
  propose splitting the PR.
- `unsafe` is forbidden by workspace lints, except in tw-ebpf and tw-common;
  every unsafe block carries a `// SAFETY:` comment.
- No unwrap/expect outside tests (clippy enforces it).
- No outbound network call unless behind a config flag that is off by default. No telemetry.
- A new detection = a rule in rules/ + positive and negative test events + a learn/ sheet.
- A new dependency must be justified in the PR and pass `cargo deny check`.
- tw-lab only targets hosts in `lab.allowed_targets`; never write real exploits or payloads.
- Every public item has a doc comment (missing_docs is a warning, CI denies warnings).

## Workflow
1. Read the issue and its TW-ID.
2. Propose a plan before touching more than one crate.
3. Write tests first, then the code.
4. Run lint and tests before calling a task done.
5. Record structural decisions as a new ADR in docs/adr/.
