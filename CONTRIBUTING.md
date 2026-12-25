# Contributing to Tracewarden

Thanks for your interest. Tracewarden is in pre-alpha, so the best contributions right now are
issues, ideas for the feature catalogue, and feedback on the design documents.

## Set up

```sh
git clone https://github.com/AlexisPac0/Tracewarden.git
cd Tracewarden
git config core.hooksPath .githooks
cargo xtask build
cargo test --workspace
```

The `pre-commit` hook runs `cargo fmt --check` and, if installed, `gitleaks`. The `commit-msg`
hook checks the Conventional Commits format.

## Branches

GitHub Flow: `main` is always green and releasable, every change goes through a pull request.

| Prefix | Use | Example |
| --- | --- | --- |
| `feat/` | New feature | `feat/TW-IDN-001-ssh-bruteforce` |
| `fix/` | Bug fix | `fix/sensor-ringbuf-overflow` |
| `rule/` | Detection rule only | `rule/TW-EXE-005-exec-from-tmp` |
| `perf/`, `refactor/`, `docs/`, `test/`, `ci/`, `chore/` | As named | `docs/adr-0007-profiles` |
| `exp/` | Research experiment, never merged as is | `exp/vmi-kvmi` |

Branches live less than a week.

## Pull requests

Pull requests are **rebase-merged**: every commit of the branch lands on `main` as it is. So
each commit must be clean on its own:

- One logical change per commit, with a message that explains why.
- Every commit builds and passes its tests. Check the whole branch with
  `git rebase --exec 'cargo test --workspace' origin/main`.
- A commit that fixes another commit of the same branch is folded into it before the push:
  `git commit --fixup <sha>`, then `git rebase -i --autosquash origin/main`. Only fixes to
  code already on `main` stay separate `fix:` commits.
- The pull request title follows the same Conventional Commits format as commit subjects; the
  "PR title" CI job checks it.
- Keep pull requests small: past about 400 changed lines outside tests, split them.

## Commits

[Conventional Commits 1.0](https://www.conventionalcommits.org/), in English, subject under 72 characters:

```text
feat(rules): detect successful SSH login after brute force

Explain why, not how.

Refs: TW-IDN-002
```

- Types: `feat`, `fix`, `perf`, `refactor`, `docs`, `test`, `build`, `ci`, `chore`, `revert`.
- Scope: the crate name without `tw-` (`engine`, `sensor`, `cli`…), or `rules`, `learn`, `docs`, `ci`, `deps`.
- Breaking change: `!` after the scope and a `BREAKING CHANGE:` footer.
- Sign your commits (`git config commit.gpgsign true` with an SSH or GPG key).
- Commit messages must not contain tool-generated attribution lines; CI rejects them.

## Pull requests

- One logical change, ideally under 400 changed lines excluding tests.
- Every new detection rule ships with positive and negative test events and a sheet in `learn/`, with its French version in `learn/fr/`.
  The desktop application and the notifications need it in plain words too: `words/en.json` and `words/fr.json`, with a French title in the second.
- No `unsafe` outside `tw-ebpf` and `tw-common`; no network call that is on by default.
- A structural decision gets an ADR in `docs/adr/`.

## Code style

- `rustfmt` and `clippy` with warnings denied in CI.
- Errors: `thiserror` in libraries, `anyhow` in binaries. Logs: `tracing`.
- Every public item is documented.

## Ethics

Tracewarden is a defensive tool. Contributions must only target machines their users own.
Attack simulations must never include real exploits or malicious payloads.
