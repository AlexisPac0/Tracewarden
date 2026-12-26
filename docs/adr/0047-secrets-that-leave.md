# 0047. Secrets that leave

- Status: Accepted
- Date: 2026-12-26

## Context

Tracewarden tells who reads secrets ([ADR 0022](0022-who-reads-secrets.md), [ADR 0028](0028-tokens-of-developers.md)) and which programs go to the Internet
([ADR 0039](0039-who-goes-to-the-internet.md)). Each says little alone: a backup reads the passwords of the browser, and nearly every program goes out. One program that does both is what a theft looks like, and
nothing said so.

Three things stand in the way:

- A rule reads one category of events, even with a `[sequence]`.
- The programs that may read each kind of secret are in seven rules, plus what the owner allows. A second list would be wrong the day after.
- **What is known is told from time to time only**: the same program and file once in ten minutes, the same program going out once an hour. The two events of a theft by `python3` may both be missing.

## Decision

### A rule can follow others

`tw.rule/2` is `tw.rule/1` ([ADR 0012](0012-rule-format.md)) with one more table:

```toml
category = "connection"

[after]
rules = ["TW-FIL-004", "TW-FIL-015"]
within = "1h"
```

The rule fires on an event that it matches, from a process on which one of `rules` fired at most `within` apart, or from a process that this one started. **Either can come first**: a program can be connected before it reads,
and on Windows the firewall is late.

- So whoever may read is left out here too, by the rules that are followed and by `[secrets] allow`: they raise nothing.
- The rules that are followed count when they fire, even when the rate limits hold their alert back: a flood of alerts must not hide what matters most.
- A process is told once an hour, and so is a program that takes the same files to the same address again. The alert is about the rule's own event, and has the files that were read.
- `rules` has 1 to 16 IDs, `within` goes up to an hour, and there is no `[count]` or `[sequence]` beside. A rule that names one that is not loaded, or that follows others too, is refused: it would never fire, and nothing would say it.
- It remembers 256 firings and 1,024 events of its own. Beyond, the oldest goes, and TW-SELF-008 says so.

### Which process is which

On Linux a number is enough: it is not given again before four million others, and a program that turns into another (`exec`) stays the same process. Windows gives a number again within seconds, so the program must be the
same too. A child is known by the number of its parent. The first process of Linux does not count as one: it takes in all those whose parent ended.

### What was not told is kept for a while

`tw_os::pairs` remembers, for a little less than an hour, which processes opened a secret and which went to another network, each with its event if it was not told. Once a process did both, what was missing is told, with its own time.

- On Linux, `tw-sensor` has both. On Windows it knows who goes out, and `tw-core` reads who opens what ([ADR 0032](0032-event-log-of-windows.md)): each keeps its half, and the script says to the sensor which process opened a secret.
- **The sensor still decides nothing.** It compares numbers, and does not know which programs are honest: `git` that reads its token and goes to GitHub is followed as well.
- 1,024 openings and 2,048 processes at most, the oldest go first. The same program with the same file is followed 6 times an hour: `ssh` in a loop does not fill the journal.

### Two rules

- **TW-NET-024, critical**: after the passwords or the cookies of a browser, the keyring, or several kinds of secrets, within an hour.
- **TW-NET-025, high**: after an SSH key, or a token of npm, GitHub or a cloud, within ten minutes. Editors and tools that we do not know do it honestly. Port 22 is left out: a program that speaks SSH by itself reads a key to go
  there.

Private addresses are left out of both, as in TW-NET-018.

## Consequences

- **It says that the program had both in hand, not what was sent.** We do not look inside connections, and will not.
- An honest program that is not in the lists has two alerts instead of one, until it is allowed.
- The journal has a few more events: one opening and one connection for each process of a browser, of `git` or of `ssh` that does both, within the limits above.
- An older version refuses a rule in `tw.rule/2` by its format, and says so.

## Measured

With files made for this, and nothing sent, on Fedora 45, Windows 11 and Windows Server 2025, in virtual machines:

- A program that reads then goes out, one that goes out first, a shell and what it starts, a program in `Temp`: all told. After 1 to 4 seconds on Fedora, and 2 to 40 on Windows, where the firewall is late.
- Honest use on Fedora: Firefox seven times, `git` with a token more than thirty times, npm, npx, gh, pip, cargo, podman, ansible, restic on the same disk, VS Code. One alert was wrong: `aws`, which is a script of Python there. TW-NET-025 leaves it
  out since.
- Honest use on Windows: Edge, Chrome, `git` with a token, npm, gh, aws, pip. None.
- 166 events in the whole of this on Fedora, with 7 MB for `tw-core`.

## Not seen

- **A program that has another one send for it**, unless it started it: a browser that is already open, a service of the system.
- What ADR 0039 does not see: UDP, code without a file on Windows, WSL.
- A connection that was opened more than an hour before the secret was read, and never again since.
- What was done while `tw-core` started again: it remembers nothing of before.

## Alternatives considered

- **A longer list in one rule on connections**: the sensor would have to say in the event that this process read a secret, and which. The list of who may read what would then be written twice.
- **`caused_by`**: a reading does not cause a connection. It stays for what does.
- **Telling every opening and every connection**: a browser makes thousands a day, and the journal would be its history.
- **The whole graph of who started whom** (TW-ENG-007): it will answer this and much more. This is what it takes today, and the rules will stay the same.
