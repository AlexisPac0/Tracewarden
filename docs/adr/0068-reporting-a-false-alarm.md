# 0068. Reporting a false alarm without telling who you are

- Status: Accepted
- Date: 2027-01-02

## Context

A false alarm is the only thing that Tracewarden cannot find by itself. Most come from programs that nobody here has: whoever sees one has to say it. Until now, the form on GitHub asked them to paste the alert after removing the addresses and the names by hand. Few do, and those who do forget some.

Tracewarden sends nothing, and that does not change.

## Decision

**A text, that its owner reads and pastes.** A button under each alert, or `tracewarden report NUMBER`, writes it. The application shows it whole, with a button to copy it and one that opens the form on GitHub. The address of this form is always the same: nothing of the alert is in it, as an address is sent as soon as it is opened.

### A list of what is told, and not of what is hidden

Each field of an alert is on a list, in `crates/tw-cli/src/report.rs`, with the form in which it is told. One that is not there is left out, and the text says its name only: a field added later is private until someone decides.

| What | What is told |
| --- | --- |
| what was seen: the kind of secret, the port, the tool | as it is: one of our words, or a number |
| a program, a script | its name, and the folders that every machine has: `~/.cache/uv/…/tool` |
| a file | the same, without its name unless everyone has it: `~/…/….odt` |
| a skill | its name, and what is in it: it comes from elsewhere |
| where a program was downloaded from | the site, without the page |
| an address | "the Internet", "the local network" or "this machine only" |
| a user | "root", "a service" or "a person" |
| a command, the name of a user, of a machine or of a device, a note | nothing |

The name of a person found in one of the paths is replaced wherever it is, as in `/tmp/for-alice`.

The version, the system and its processor are added.

## Consequences

- It is in English, as the rest of what is written about the code. Whoever reports it can write in French beside it.
- The name of a program can still say something, if its owner made it: that is why the text is read first.
- The application starts one more program: the browser of the user, with one fixed address.

## Alternatives considered

- **Fill in the form by its address**: one click less, and the alert would be with GitHub before its owner has read it.
- **Send reports to a server of ours**: it would be the first thing that leaves, and a server to keep.
- **Hide what looks private**: what is missed is published.
