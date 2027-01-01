# 0070. Packages as they are installed

- Status: Accepted
- Date: 2027-01-02

## Context

[ADR 0065](0065-malicious-packages.md) compares what is installed with the public list of malicious packages, when someone asks. It left for later "a word when `npm install` names a package of the list". A package does its harm in the seconds when it is installed, or the first time that it is used. Whoever asks the day after learns what
they lost.

Most of those who are hit are hit in the first hours, before any list has the package. So a list is not enough either.

npm 12, of July 2026, asks before it runs the script of a package. Most systems still have an older one, which does not: Fedora 45 comes with npm 10. And thieves already go around it, with the file that compiles a package, or with one that Python reads each time that it starts.

## Decision

### Each package is looked at as it arrives

An installer writes, for each package, a file that says what it is: `package.json` in `node_modules`, or `METADATA` in a folder `.dist-info`. `tw-sensor` already hears of each file that is written, for ransomware and for skills ([ADR 0067](0067-booby-trapped-skills.md)). So nothing has to know `npm`, `yarn`, `bun` or `pip`, nor what started them: an
assistant that installs something is seen as its user is.

Less than a second later, once the rest is there, the sensor sends this file as it is, with the scripts that it names, and `tw-core` judges: what has all the rights reads nothing that an attacker wrote, but for the question whether the word `install` is there. Most packages run nothing. Without a list, those are not even sent.

### Two things are told

| Rule | What it is | |
| --- | --- | --- |
| TW-SUP-001, `critical` | It is on the public list, as a whole or in this version | Needs the list |
| TW-SUP-004, `high` | What it runs when it is installed is hidden, or fetched from elsewhere and run at once | Needs nothing |

What is looked at for the second: `preinstall`, `install` and `postinstall`, with the scripts that they name; the commands in `binding.gyp`; and the lines of a `.pth` file that Python runs at each start. Hidden is a long text that is decoded and run, or names of variables such as `_0x3f2a1b`, which a program that scrambles others gives.

It is `critical` for a known one because there is nothing to weigh: someone looked at it, and the clock runs. Nothing is stopped for it. What the package then does is stopped as any thief is ([ADR 0050](0050-stopping-a-thief-of-passwords.md)).

### Measured on those that exist

12,000 packages were taken by chance among all those of npm. With about a hundred that everyone knows and that run something, and a hundred others, **532 run something when they are installed. None that is honest was told.** Nothing of them was run.

Two others were told: their names are nearly those of known packages, and they run a scrambled script whose name is made of random letters. Neither was on the list that day. This is what the second rule is for.

### The list goes to `tw-core` through the sensor

It is in the home of whoever downloaded it, and `tw-core` cannot read homes. So the sensor sends it, like the files of a package: when `tw-core` starts, and within a minute after it changed. `tw-core` keeps eight bytes for each name instead of thirty: about two megabytes.

### The list of each day, for whoever asks

ADR 0065 said that the list is never downloaded by itself. **This stays so unless someone turns it on**: `tracewarden packages --daily on`, or a box in the application, next to what it does. A list of last month says nothing of the package of this morning, and nobody types a command each day.

- **The program of the notifications does it**, in the session of the user. No service of Tracewarden opens a connection, and none has to be allowed to.
- Once a day, while the session is open, about 2 MB. The one who has the list sees what ADR 0065 says, and nothing more.
- Then what is installed is compared with it, and a notification names what was added: a package is often found to be bad hours after someone installed it. Each is told once. It is not in the journal, as what is seen from a session is not.

## Consequences

- The first rule needs an action of its owner, once. The documents and the application say so.
- An installation of a thousand packages sends a thousand small files through the socket, when there is a list. They wait for each other, so that other events are not lost.
- A program of the user can change the list in their home. It can change the packages too.
- The name `0.0.1-security` is that of an empty package that npm puts in the place of a bad one. It is told: something asked for that name.

## Not seen

- **A package that nobody reported and that hides nothing**, or that waits until it is used. What it reads and where it goes are, by the other rules.
- What `pnpm` and `uv` take from what they already had: nothing is written, only linked. The first time it is seen where it is unpacked if this is in a `node_modules`, and the list of each day finds the rest.
- On Windows, a package in a new folder right in the home, in its first half minute.
- A script of more than a megabyte after its first one, and more than eight scripts.
- Packages of Rust, Go, Ruby, Java and the AUR, as in ADR 0065.

## Alternatives considered

- **Stand between `npm` and its registry**, as some tools do: it would see all before it is written. It would also have to be trusted with each connection, and breaks when a proxy is there already.
- **Put a command `npm` of ours before the real one**: an assistant, an editor or a script calls the real one by its path.
- **Have `tw-core` download the list**: the one that reads what attackers write would be the one that goes to the Internet.
- **Turn the list of each day on for everyone**: it is what an antivirus does. We said that Tracewarden opens no connection that nobody asked for, and this is worth more than the clicks that it costs.
