# 0069. Assistants that read secrets

- Status: Accepted
- Date: 2027-01-02

## Context

A coding assistant works with the rights of its user. What it reads is sent to the company that runs it, and what it reads can tell it what to do: a page, an issue, a skill. A private key that it opens is no longer only on this machine.

Tracewarden already told that `cat` read an SSH key ([ADR 0022](0022-who-reads-secrets.md)). It did not say that an assistant had asked `cat` to, which changes what it means, how serious it is and what to do.

## Decision

### Events say for which assistant a file was opened

An event on a file has `target.assistant`, a name of the list in `tw_os::assistants`: Claude Code, Codex, Gemini CLI and a few others. It is in `tw.event/6`.

It is the first assistant found among the program itself and those that started it, one above the other, by the name of the program, the folder of its versions or its package of npm.

- **On Linux**, `tw-sensor` asks the kernel, and for a process that is over, what it saw start. The program that opens a secret waits while it is asked who it is ([ADR 0022](0022-who-reads-secrets.md)), so its parents are nearly always there.
- **On Windows**, `tw-core` follows the record of each start: what an assistant starts is marked, and so is what this starts in turn. One that was open before is only known by its own name.

**A name is no proof.** A program can call itself `claude`. It gains a more serious alert, and nothing else: no list of who may read trusts this field.

**Editors are not in the list**, even those with an assistant inside. The terminal of Cursor or of VS Code has the editor above it, and there it is a person who types.

### A rule can be told in the place of others

Nine rules know which programs may read each kind of secret. A tenth with its own list would be wrong the day after, and one that fires beside them would tell the same thing twice. `tw.rule/4` is `tw.rule/3` with one more key:

```toml
instead_of = ["TW-FIL-014", "TW-FIL-015"]
```

The rule reads the events on which one of those fires, and no other. If it matches, its alert is raised in the place of theirs.

- Those that it replaces have fired all the same: for the rules that follow them ([ADR 0047](0047-secrets-that-leave.md)), and for what is stopped ([ADR 0050](0050-stopping-a-thief-of-passwords.md)). Only what is said changes.
- So who may read is left out here too, and what its owner approved ([ADR 0049](0049-saying-that-something-is-normal.md)).
- It has 1 to 16 IDs, and neither `[count]`, `[sequence]` nor `[after]`. A rule that names one that is not loaded, that names others itself or that reads other events is refused, as it would never fire.

### TW-AI-003, high

With `instead_of` the rules on the secrets of a browser, of SSH, of keyrings, of a developer, of wallets and of sessions. `high` for all: a token read by a tool is `medium` as the tool may have a reason, and the same read by an assistant has left.

The decoys keep their own alert, which says more.

## Consequences

- What `git`, `ssh`, `gh` or `npm` read when an assistant runs them is not told: these may read it.
- The sensor looks at up to 24 processes for each secret that is opened, which takes some tens of microseconds, after the program was answered.
- The same program is told again within ten minutes if it now works for an assistant.

## Not seen

- A secret in a file that Tracewarden does not know, such as `.env`. Reading it is often what was asked.
- What an assistant reads that is no secret: the whole home is open to it, and telling each file would be noise.
- An assistant that runs somewhere else, with its own copy of the files.
- What it started and left behind: once its parent is over, a process belongs to the first one.

## Alternatives considered

- **Refuse the reading**: the gate could say no. A false alarm would then break `git push`, and assistants have settings for it, that the sheet shows.
- **One title more on the existing rules**: the severity, the sheet and the advice would stay those of a thief.
- **The variables that assistants give to their commands**, such as `CLAUDECODE`: anyone can remove them, and each has its own.
