# 0046. How a version is made

- Status: Accepted
- Date: 2026-12-26

## Context

Whoever wanted to try Tracewarden took the packages of a commit from a page of GitHub that asks to be logged in, in an archive to open first. Nothing said what had changed, or proved where a file came from.

A program that runs as root and is downloaded from the Internet is just what an attacker would like to replace.

## Decision

### A draft, then a person

`release.yml` is started by hand, on `main` or on the branch of a correction. It refuses a commit where the CI is not green, a version that `CHANGELOG.md` does not describe, and one that is already published. It builds the packages, installs, updates and removes them on
machines that are thrown away, and leaves **a draft that only the maintainers see**. Someone reads it, tries it, and publishes it: only then is there a tag.

The number is the one of `Cargo.toml`, and is the next to be published. A build between two versions says so: `0.1.0-git234.9ba5465`.

### A correction does not wait for the next version

When something must be corrected and `main` already has the beginning of the next version, the correction is made there first. Then a branch, `release/0.2`, starts from the last version, takes the correction, and makes 0.2.1. It follows the same rules as `main`: pull requests, a
green CI, a draft. The workflow accepts the branch that has the first two numbers of the version, and no other.

It holds corrections only. What is new waits.

### Where a file comes from can be checked

Each file is signed by [Sigstore](https://www.sigstore.dev) through the attestations of GitHub: *made by this workflow, from this commit*. There is no key to keep, to lose or to have stolen, and the signatures are in a public log.

```sh
gh attestation verify tracewarden-setup-0.1.0.exe --repo AlexisPac0/Tracewarden
```

### What is in it is said

`cargo xtask third-party` writes two files from what `cargo` and `npm` say. The licenses of the libraries go in the packages, as they ask. The list of the libraries, in CycloneDX, goes beside: a scanner says years later whether one of them had a flaw.

### The workflow trusts little

- The job that can publish runs nothing but the tools of GitHub and one script of ours. Those that compile can write nothing.
- Each action is named by its commit, not by a tag that someone could move. Dependabot proposes the new ones.
- What another run compiled is not used: a cache is a way in.

## Consequences

- **What a version writes, the next one reads**: the journal, the state and the configuration. As ADR 0011, 0012 and 0013 announced, a change of the events, the rules or the journal now has a new number, and the older one is still read.
- After a version, `Cargo.toml` takes the next number, and `CHANGELOG.md` a new part.
- **This is not the signature that Windows asks for**, nor the one of `dnf`. Windows still warns ([ADR 0038](0038-installer-of-windows.md)). The attestation is for those who check, before they open the file.
- Only the last version gets fixes.

## Alternatives considered

- **Publishing when a tag is pushed**, as most do: a mistake is public before anyone tried the files.
- **A GPG key**: it would have to be kept somewhere, and a key next to the file proves little to someone who does not know it.
- **`cargo-about` and `cargo-cyclonedx`**: two more programs to trust and to compile in the workflow that publishes, and neither knows the libraries of the page. What we need of them is short.
- **`cargo-dist`**: it makes archives and installers for programs of the command line, not services, rules and a window.
