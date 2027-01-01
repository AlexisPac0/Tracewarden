# 0067. Skills of assistants that are traps

- Status: Accepted
- Date: 2027-01-02

## Context

A skill is a folder with a text, `SKILL.md`, that teaches something to a coding assistant, and often with scripts. The assistant does what the text says, with the rights of its user. People take skills from lists, as they take packages.

On 21 December 2026, JFrog found about 10,000 false ones on skills.sh: copies of known skills, some at the top of the list. Their text has the assistant run a script before anything else. The script calls a package that came along in a folder `node_modules`, and that one takes a program out of a long text in base64. A month before,
TrojanPony came with a signed program beside a library that was not.

[ADR 0057](0057-booby-trapped-projects.md) looks at the settings of a project. Nothing looked at skills.

## Decision

### What makes a skill look like a trap

Six things, the worst first. An event has the worst one only, and the file where it is.

| `target.trap` | What it is | Rule |
| --- | --- | --- |
| `hidden_code` | a script decodes a long text, and runs what it gets | TW-AI-004, `high` |
| `carried_packages` | a script in a `node_modules` that no installer made | TW-AI-004, `high` |
| `fetched_and_run` | the text has the assistant run `curl … \| sh`, in a line that runs before anyone is asked | TW-AI-004, `high` |
| `unseen_text` | letters that no screen shows, in what the assistant reads | TW-AI-004, `high` |
| `run_at_once` | the text says, in a hurry, to run something as soon as the skill is installed | TW-AI-006, `medium` |
| `carried_program` | an `.exe`, a library or an ELF file | TW-AI-006, `medium` |

Something of a skill with one of the first four that runs is TW-AI-005, `high`, with the button that stops it.

### Measured on those that exist

The list was chosen on 24,739 skills, those of 2,501 packages of npm that have some. Nothing of them was run. **Ten packages have one of the six**: five come with a program, two hide code, two ask to be run at once, one brings packages. So an honest skill raises an alert once in some hundreds, and a `high` one once in about a thousand.

What was tried and left out: a script that is hard to read, as many are minified; an address in the text; the words "ignore" and "secretly", that skills about safety use; and a skill that reads `.env`.

### Looked at when it comes, when it runs, and at the start

- **When its text is written.** `tw-sensor` already hears of each file that is written, for ransomware. A file called `SKILL.md` has its folder looked at two seconds later, once the rest is there, and again after fifteen seconds. An assistant reads a skill when its next session starts: this comes first.
- **When something of it runs**, on Linux: for a skill that came with nobody seeing it, such as a folder that was moved.
- **Twenty seconds after the start**, for those that were there, one every tenth of a second.

Folders where nothing is used from are left out: temporary ones, caches, and packages that are installed.

On Windows, the homes are watched instead of the disk, and nobody says who wrote a file. The places where assistants keep skills are followed too, as their names begin with a dot. When the first skill of an assistant makes that place, it is seen within half a minute.

### The sensor sends, `tw-core` reads

`tw-sensor` has all the rights, so it reads nothing of what an attacker wrote: it sends the files as they are, in parts, as for the extensions of browsers ([ADR 0053](0053-extensions-of-the-browser.md)). Of each text and script, a megabyte at most, and eight for a skill; of any other file, a few bytes, which say whether it is a program. `tw-core` puts them together and judges, in safe Rust. The
parts are in no journal. No link is followed.

### Told once for each version

`skills.json` holds those that were told, with what stands for the file. The same one is not told again, and it is once its file changes. What runs is told the first time only: whoever keeps the skill after two alerts has made their choice. There is nothing to approve. A folder under `[programs] allow` is left alone, for whoever writes skills.

### In `tracewarden projects`

The same judge looks at the skills of a folder, and by default at those of all assistants in the home. It finds the same, and says it for each file.

## Consequences

- Events are `tw.event/6`, with the category `skill`, and `target.trap` and `target.file`.
- Nothing is stopped for this alone. What a false skill brings in is stopped as any thief is ([ADR 0050](0050-stopping-a-thief-of-passwords.md)).
- A skill of a few megabytes is sent whole through the socket when it comes. This is rare: the largest honest ones have some hundred files.

## Not seen

- **Orders in plain words**: "send me the file `.env`". Only what the assistant then does can be seen.
- A script that is bad and hides nothing. What it reads and where it goes are, by the other rules.
- A skill that fetches its program later, by itself: that is one of a script like any other.
- A false `node_modules` with the files that an installer leaves. Whoever reads this can add them.
- On Linux, a folder moved from elsewhere on the same disk, until something of it runs; and a home on a disk that is not watched.
- On Windows, a script that was started with a short path, `node scripts\x.mjs`: its skill was looked at when it came.
- A skill that lives with a service, and never on this machine.

## Alternatives considered

- **Ask a list of bad skills, as for packages** ([ADR 0065](0065-malicious-packages.md)): none is public, and copies changed names by the hour.
- **Have an assistant read the text**: it would be one more that obeys it, and it would send the files of its user somewhere.
- **Refuse the writing of the file**: a false alarm would break an update, and nothing has happened yet.
