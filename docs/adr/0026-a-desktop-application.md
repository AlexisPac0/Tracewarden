# 0026. A desktop application next to the command line

- Status: Accepted
- Date: 2026-12-23

## Context

Everything Tracewarden knows is in a terminal. That suits a server. On a PC, whoever is not at ease with one sees a notification, then
has to type `tracewarden learn …` to know what to do. TW-UI-006 planned a web page for later. A PC needs something sooner, and simpler.

Both stay: the application shows what the command line shows, from the same place.

## Decision

### An application, not a web page

A page served on `localhost` is a port open on the machine, and any site open in the browser can try to reach it. It would take a
password, a check of where each request comes from, and care forever. **The application opens no port**: it asks `tw-core` through the
socket of [ADR 0010](0010-local-status-api.md), which the kernel only opens to the group `tracewarden`.

### Tauri

The windows are drawn by the web engine of the system (WebKitGTK), and the rest is Rust:

- it reuses the library of the command line, so both ask, name and judge in the same way;
- there is no browser inside, as Electron has: a few megabytes to install. It takes memory while its window is open, and none after:
  nothing of it runs in the background. The notifications stay with `tracewarden watch`;
- screens are in React and TypeScript, which many people know.

It lives in `app/`, **with its own workspace, lock file and checks**. It brings hundreds of crates. None of them is linked by, or
changes the version of anything in, `tw-sensor`, `tw-core` or the command line.

### It only reads

- It runs as the user, with no more rights than them, and changes nothing. A button that acts needs a decision of its own
  (ADR 0010 says so too): [ADR 0049](0049-saying-that-something-is-normal.md) is the first.
- The page can call a short list of functions, written in Rust: no files, no commands, no network, none of Tauri's own plugins.
- Its content policy refuses everything that is not part of the application. Fonts are inside it.
- What it shows was partly written by attackers: names of files, of users, of USB sticks. It is always put on screen as text, never
  as HTML, and the characters that hide or turn text around are shown as codes, as the command line does.

### The history of `tw-core`

An application that is empty each morning is of no use. `tw-core` only told the 20 last alerts since it started. It now keeps the 500
last ones, and how many events of each kind came in each 10 minutes of the last two days, in `history.json` next to the journal. A new
request, `history`, reads them.

The journal stays the reference: it is complete, and nobody can change it unseen. `history.json` is a convenience. If it is lost, the
list starts again.

### English and French

The application is in English, or in French when the session is. The sheets of `tracewarden learn` have
both languages too, and a test keeps them in step.

## Consequences

- One more thing to build and to check, with two package managers. The checks of the rest do not wait for it.
- GTK 3, which Tauri uses on Linux, gets no new version, only fixes. Its Rust bindings were given up in 2024, then taken up again.
  Tauri is moving away from it.
- Five crates of Tauri are under MPL-2.0, which asks to publish the changes made to them. We make none. `app/src-tauri/deny.toml`
  allows them by name.
- Whoever can use the application could already use `tracewarden status`: nothing new is shown to anyone.

## Alternatives considered

- **A web page**: see above. It may come back for the servers of a network, with its own decision.
- **GTK 4 in Rust**: lighter, and at home on GNOME. Fewer people can help, and Windows would need another one.
- **Electron**: a whole browser, ten times the size, to update at each of its flaws.
- **A better terminal** (TW-UI-004): still planned, for servers.
