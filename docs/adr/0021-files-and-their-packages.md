# 0021. Comparing installed files with their packages

- Status: Accepted
- Date: 2026-12-23

## Context

An intruder with root replaces `ssh`, `ps` or a library with a copy that lets them in, or hides them. The package
manager knows what every file was when it was installed. TW-FIL-002 compares the two.

`rpm -Va` and `debsums` do it already. Their output is long, mixes settings with programs, and comes from a program of the
machine that may be compromised. Most people have never run either.

## Decision

### Read the database, run nothing

As every check of the audit ([ADR 0016](0016-audit-and-score.md)), it reads files and nothing else: not even `rpm` or
`dpkg`. This also lets it look at **the disk of another machine**, mounted in `/mnt` from a live USB key, where the kernel is
not the intruder's.

| System | Where | What it says of a file |
| --- | --- | --- |
| Debian, Ubuntu, Proxmox | `/var/lib/dpkg/info/*.md5sums` | MD5 of the content; nothing on settings or permissions |
| Fedora, RHEL | `rpmdb.sqlite` | SHA-256, permissions, owner, whether it is a setting |

MD5 is broken for one who writes both files, not for one who must match a file already published, as here.

### What is told

- **Changed**: the content, the kind (a link in place of a file), a new `setuid` bit, a file everyone can now write, or one
  that root no longer owns. The last three when the package says what they were.
- **Settings changed** are apart: that is what they are for. TW-FIL-001 watches the ones that matter.
- **Missing**, but for documentation, which containers leave out on purpose.
- What was tightened, such as a `setuid` bit removed, is not told. Neither is the date.

### The RPM database is read by our own code

It is an SQLite file. The usual library is a large C program, and a file from a suspect disk is just what it should not be
given: the version that works with our oldest Rust has a published flaw on such files (RUSTSEC-2026-0459). Only one table
is needed, read from its first row to its last. That is a few hundred lines of safe Rust, with every length checked.

### A command of its own

It reads several gigabytes, which takes a minute or more. `tracewarden audit` answers at once, and stays so.

## Consequences

- **An intruder with root can change the database too**, or the kernel, which then shows the old file. It takes more care than most
  have. Looking from a live USB key defeats the second, not the first.
- A file that no package installed is not looked at: a new program in `/usr/local/bin` is for `tracewarden hunt`.
- An honest machine has a few differences: `pip` run as root, a certificate bundle replaced by an administrator. What was
  changed on purpose can only be told by its owner.
- A few packages of Debian give no sums. They are counted.

## Alternatives considered

- **Running `rpm -Va` and `debsums`**: simple, and trusts the machine to judge itself.
- **SQLite through `rusqlite`**: see above. It will come with the alerts of [ADR 0004](0004-storage.md), on files that
  only Tracewarden writes.
- **Hashes of the distribution, from the network**: they would settle the first consequence. No connection is made unless asked
  for ([ADR 0005](0005-local-first.md)); an option later.
