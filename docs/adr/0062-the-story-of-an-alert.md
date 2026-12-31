# 0062. The story of an alert

- Status: Accepted
- Date: 2026-12-31

## Context

An alert says that `node` read an SSH key. It does not say that `npm install` started a shell, that started this `node`, that then went to another machine. Whoever reads it has to guess, and what they guess decides whether they press **It is normal** or **Stop this program**.

Large companies have it: their tools send every program that starts to a server, which draws the tree. Tracewarden has one machine, no server, and 200 MB.

## Decision

### Remembered, and bounded

`tw-core` remembers what each process ran, which one started it, and what each did that an event said: a secret that it read, the machines that it went to, files that it encrypted, a change of the system. Every event goes there, before the rules. **No rule reads it**: a story explains, and
decides nothing.

It is bounded: 2048 programs, 24 things done by each, and 64 changes that nobody saw the author of. What an alert is about, and those that started it, are forgotten after the others.

### Where it begins

Everything on a machine comes from its first process, and a story that begins there says nothing. So it begins under what a person opens programs from: a terminal, a browser, the desktop, the file manager, an editor, mail. That is said in one line above, and its other children are not
told.

A name is not enough: a thief can call itself `firefox`. On Linux, it counts only in a folder where only root writes. On Windows, many browsers and editors are installed in the folder of their user, so the end of their path is looked at. If a thief manages to pass for one, the story begins
too late; no alert depends on it.

### What the sensor tells more

On Linux, the sensor does not tell what repeats ([ADR 0027](0027-which-programs-start.md)), and what was there before it was never seen to start. So `tw-core` would not know who `bash` is.

Before the first event about a process, the sensor now tells who it is and those that started it, up to 12: once each, and again when `tw-core` starts again. It is a `process` event whose action is `known`: it is no news, no rule looks at it, and it is not in the activity. On a machine
at work, that is a few events a minute.

On Windows, each start is told already.

### Kept with its alert

When an alert is written, its story is kept under its number, and goes on as long as its programs do something: what a thief does after the alert is what matters most. The last 100 are in `stories.json`, next to the journal, so that they are still there after a restart. It is no part of the
journal: it is not chained, and what it says can always be found again there, event by event.

Something that nobody saw the author of, such as a file that appeared in `/etc`, is told if it happened within 10 seconds of something else in the story, and says so. It may have nothing to do with it.

### How to read it

The application shows it under each alert: what happened, in order, one line each. `tracewarden story NUMBER` prints the same. 24 programs and 48 things at most, those that lead to the alert first.

The local API has one more request, `{"request":{"story":812}}`. It only reads, and only what alerts are about: a program cannot use it to see what the others do.

## Consequences

- What programs were asked is now kept on disk for 100 alerts, cut at 200 characters. It may hold a password that was typed in a command. The file is readable by `tw-core` alone, as is the journal, and whoever may ask for the state of the machine already sees such text in alerts.
- The same words are said by the application and the command, in `words/`.
- What to set aside once a program is stopped can be found from here: it is what the next decision is for.

## Not told

- What Tracewarden does not look at: ordinary files, what is typed, what is sent.
- What a program asks another one to do for it, through D-Bus, a service or a planned task: the story of that one begins with the system.
- A program that ended before the sensor could look at it is shown without its name.
