# 0065. Comparing packages with the list of those that are malicious

- Status: Accepted
- Date: 2026-12-31

## Context

Whoever writes programs installs hundreds of packages that others wrote. In 2026, worms went through npm several times, and thieves put new ones on PyPI every week. Tracewarden sees what they do: read tokens ([ADR 0028](0028-tokens-of-developers.md)), go to the Internet, hide in a project ([ADR 0057](0057-booby-trapped-projects.md)). It does not say which
package did it, nor find one that is still there from last month.

Someone already keeps the list: the [OpenSSF](https://github.com/ossf/malicious-packages) collects those that researchers and registries report, and [OSV](https://osv.dev) publishes it with the rest of its data. At the end of 2026 it has about 240,000 names of npm and 18,000 of PyPI. OSV can be asked for a package, or for a thousand at once.

**But asking says what one has.** The list of the packages of someone says what they work on, and for whom. And Tracewarden opens no connection unless it is asked to.

## Decision

### The list comes here, and nothing leaves

`tracewarden packages --update` downloads the whole list, and the comparison is made on this machine. The names of the packages go nowhere. The one who has the list only sees an address and the word `tracewarden`, as for any page.

**It is never downloaded by itself.** There is no setting for it: someone writes the option, or presses **Download the list**, after being told what it does. When the list is more than three days old, the command and the application say so, and offer the one of today.

`curl` downloads it. Both systems have one, that they update; a library for encrypted connections in ours would be the largest part of it, and one more thing to keep safe. Only `https` is accepted, wherever it is sent.

### A smaller list, made each day

The data of OSV is 260 MB, one file for each entry. `.github/workflows/lists.yml` makes one text of it each night, and puts it on the branch `lists` of this repository: always one commit, so that nothing grows. It is 6 MB, and 2 MB to download.

- One name on each line: the whole package is malicious. Or a name and a version: this version of an honest one.
- What was withdrawn is left out.
- The first line has the date, and the last one says that nothing is missing. One with less than a thousand names is refused: an empty list would say that all is well.

It is a text that anyone can read, compare with the source, or replace: `--list FILE`.

The part that makes it can only read this repository, and the one that writes runs nothing that was downloaded.

### What is compared

What is installed, wherever it is in the home of whoever asks, and where packages are put for everyone: `package.json` in each `node_modules`, those of `npx` and of `pnpm` included; for Python, the names of the folders `.dist-info`, in each environment, those of `uv` and `pipx` included. Names and versions only. Nothing is run and no link is followed.

It takes a few seconds, so it is done when asked: `tracewarden packages`, or **Check my packages** in the application.

### No alert

A package does its harm when it is installed. An alert that comes when the list has it is hours late, and what matters then is what to do: the sheet `malicious-packages` says it, in order. What stops the harm are the alerts on what a package does.

## Consequences

- Whoever controls the branch `lists` can hide a package or accuse an honest one. They could change Tracewarden itself. Nothing is removed because of the list.
- The list is as good as those who report. A package that nobody saw is not on it.
- One more workflow writes to this repository, each night. Without it, the list ages and says so.

## Left for later

- The packages of Rust, Go, Ruby, Java and the AUR. The list has 33 entries for Rust.
- The files that say what to install (`package-lock.json`, `uv.lock`), to look before installing.
- A word when `npm install` names a package of the list.
