# 0016. The audit and its score

- Status: Accepted
- Date: 2026-12-23

## Context

`tracewarden audit` tells how well a machine is set up, before any attack (TW-AUD-001 and the
features marked AU in the catalogue). It runs on demand, often as root, on machines people depend
on. Its score is what people will compare and remember, so it must mean something.

## Decision

### Checks only read files

A check reads files under a root, `/` normally, and returns whether something is as it should be.
**It runs no command**, opens no connection and changes nothing.

- An audit is safe at any time, and needs no trust in the programs of a machine that may be
  compromised.
- Tests build a machine out of a few files in a temporary folder, bad ones included. No test needs
  root or a virtual machine.
- What only a command tells is left out for now: pending updates, live firewall rules.

A check never writes the fix itself. It says what was found, why it matters and what to do.

### Four outcomes

*Passed*, *failed*, *not applicable* (no such service here) and *unknown* (it could not be read).
Unknown is never taken for passed: it is shown, and the score then reads "at most".

### The score

Each check counts for its severity: low 1, medium 3, high 6, critical 10, info 0. The score is the
share of these points that passed, rounded down, over the checks that apply and could be made.

**A failure also sets a ceiling**: 30 for a critical one, 60 for a high one, 90 for a medium one, 99
for a low one. A plain share would let twenty small checks hide a second root account, and adding
easy checks would raise everyone's score. 100 means that nothing is left to fix.

## Consequences

- A score only compares with one of the same version: new checks change it.
- Run as a user, the audit works and says what it could not see.
- A machine already compromised can lie: the kernel shows what an intruder with root wants. The
  audit measures how well a machine is set up; looking for an intruder is `tracewarden hunt` (P2).

## Alternatives considered

- **Running `sshd -T`, `ss`, `nft`...**: more exact in places, but root runs programs whose output
  changes with versions and languages, and tests need all of them.
- **Points taken from 100 for each failure**: two machines with the same faults could not be told
  apart from one with ten times more things to check, and many small faults end below zero.
- **OpenSCAP or CIS profiles**: complete, and made for auditors. Their hundreds of lines do not tell
  someone at home what to do first. TW-AUD may import them later.
