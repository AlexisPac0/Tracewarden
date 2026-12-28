# 0053. Extensions of the browser

- Status: Accepted
- Date: 2026-12-28

## Context

An extension that sees every page sees passwords before they are sent, and what the bank shows. Stores and browsers ask before they add one. Thieves who already run a program go around both: they write the extension in the file where the browser keeps its list. Several did in 2026,
[KREMLIN](https://www.bleepingcomputer.com/news/security/malware-bypasses-browser-checks-to-force-install-chrome-edge-extensions) among them. TW-FIL-004 sees who reads the passwords of a browser, and nothing of this: here, it is the browser itself that reads them.

What each browser writes was looked at on real ones, Chrome and Edge 159 and Firefox 164, on Linux and on Windows, with an extension of the store, one loaded in developer mode, one put by a rule and one by another program.

- Chrome and those made from it: `extensions.settings`, in `Secure Preferences` on Windows, which is written a few times a day, and in `Preferences` on Linux, written every few seconds while the browser runs. `location` says where each one comes from.
- Firefox: `extensions.json`, with `foreignInstall`, `installTelemetryInfo` and `sourceURI`.

## Decision

### What is told

An extension that a browser did not have, or that now comes from elsewhere:

| | Comes from | Severity |
| --- | --- | --- |
| TW-EXE-019 | a folder, in developer mode | high |
| TW-EXE-020 | a file, a rule for the browsers of the machine, or another program | medium |
| TW-EXE-021 | the store | low |

**The first is what thieves do**: it is the only place where a browser takes any folder, without a signature. So a list of bad extensions is not needed, and nobody has to be asked.

Each is told once. There is no list of what is allowed: once told, it is known. What comes with a browser is left out, and so are themes. An extension that says that it comes with the browser is only believed if the store has it too.

The first time that a file is seen, all that it holds is taken as known, since nothing says when it came. Once Tracewarden has been there for ten minutes, what runs from a folder is told even then: a new profile of the browser that starts with one is a thief who
made it, or someone who writes extensions. `tracewarden hunt` shows those that come from no store.

### Who reads the file

Those files are in homes, where only the sensor can read, and they are JSON that a thief may have written. **The sensor does not read them: it sends them as they are**, as it does for the logs of web servers ([ADR 0018](0018-reading-web-server-logs.md)). They go in pieces of 64 KiB, 8 MiB at most, and
`tw-core` puts them together, reads them, and keeps what it needs: for each file, the number of each extension and where it came from. The pieces themselves are not kept in the journal.

On Linux, sending 200 KB every ten seconds because a window was moved would cost too much. The sensor looks for runs of 32 letters from `a` to `p`, which is how Chrome names an extension, and counts each. If the count is the same, the change waits, ten minutes at most: a thief who keeps the
number of an honest extension and changes the rest is seen then.

## Consequences

- Whoever writes extensions has an alert for each folder that they load, once.
- Signing in to a browser on a new machine brings its extensions, and as many low alerts, which the application shows as one.
- `tw-core` receives a file that also has settings of the browser, such as its first page. It forgets it at once.

## Not seen

- Who wrote it. A program that writes in the files of the browser can write that the store gave it: it is then told as low, and no more.
- An honest extension whose update is not, once it was sold. The browser writes no trace of it.
- One started with `--load-extension`, which the browser does not write. The browsers of Google refuse it since 2025.
- A browser that is not in the list, or whose profile is elsewhere.

## Alternatives considered

- **Watching who writes the file**: a program that is no browser. It would say who did it, and miss those that drive the browser itself. It may come on top.
- **Reading the file in the sensor**, which knows how to ask for one field: a reader of JSON with all rights, on what a thief wrote.
- **Letting the notifications look**, which run as the user: no rights at all, but nothing in the journal, and nothing seen while nobody is there.
- **Removing it ourselves**: the browser would write its list again, and may take the change for an attack. Its own page does it well.
- **Asking the store about each one**: a connection for each extension of our users.
