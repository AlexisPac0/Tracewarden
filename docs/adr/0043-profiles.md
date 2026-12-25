# 0043. Profiles

- Status: Accepted
- Date: 2026-12-25

## Context

The same thing is not as serious everywhere. A wrong password by SSH, on a PC at home, comes from someone in the house. On a server it comes from the whole Internet, all day. A program that opens a port is a
game on a PC, and an administrator or an intruder on a server. In a lab, the owner is the one who attacks.

The rules were written for a PC. Elsewhere they ring too much, or not enough, and whoever is rung too often looks at nothing any more.

Later, people should be able to share how they protect a kind of machine. What comes from someone else must not be able to harm.

## Decision

**A profile says how serious each rule is, and nothing else.** Three come with Tracewarden, in `profiles/`, inside `tw-core`:

| | |
| --- | --- |
| `pc` | The default. The rules are written for it: it changes nothing |
| `server` | What never stops, such as passwords tried by everyone, is `low`. What is new on it, a port, a tool that goes out, a program in `/tmp`, is `high` |
| `lab` | What the owner does by hand to learn, `ncat`, scans, wrong passwords, is `low`: shown, and without a notification. What steals passwords, destroys files or changes accounts is as on a PC |

```toml
profile = "server"

[severity]              # the owner has the last word, rule by rule
TW-NET-019 = "info"
```

`tracewarden profile` says which one is chosen and why each rule changed; `sudo tracewarden profile server --set` chooses one, which writes one line and leaves the rest of the file as it is.

### What a profile cannot do

- **Turn a rule off.** There is no such word in the format. A rule at `low` is written in the journal, and shown by `tracewarden watch` and in the application.
- Allow a program, open a list, or say what is paused or banned.
- Lower a rule that is `critical`: a test refuses it for those that ship.

So a profile that comes from someone else, when that exists, can at worst make an alert quieter, and `tracewarden status` says which.

### Which severity counts

The one of `[severity]`, else the one of the profile, else the one of the rule's file. A sequence that raises its severity, such as TW-IDN-002 when the account that opened is one of those tried, still does.

An alert whose severity is not the one of the file keeps the one of the file too, in `rule.severity`: the SHA-256 of the rule goes on saying what was written.

### Changing it is an alert

On Linux, the configuration is watched like the rest of Tracewarden (TW-SELF-011). An intruder with all rights who says that this machine is a lab is quieter from then on, and that is said first. On Windows,
nothing watches it yet: only an administrator can write it, and `tracewarden status` says the profile.

## Consequences

- Nothing changes for whoever has no `profile`: it is a PC.
- A rule with a new ID has the severity of its file in every profile until someone thinks about it.
- `tracewarden profile` says when a machine without a desktop is said to be a PC. It chooses nothing by itself.
- An older `tw-core` refuses a configuration with `profile`, and an older reader an alert with `rule.severity`.

## Not done

- The score of the audit does not depend on the profile. Some checks matter more on a server: to do with real ones in hand.
- Sharing a profile (TW-PRF-003): the format is ready, but it needs a way to say who wrote it.
- What is "new" is told once, in a lab too.

## Alternatives considered

- **A folder of rules for each profile**: three copies of each rule, which would soon differ.
- **Turning rules off**: simple, and it blinds. Nobody remembers in a year what was turned off.
- **Guessing the profile**: a mistake would be silent.
- **Different counts and delays**: how many wrong passwords, in how long. It says more, and nobody could tell what a rule does any more without reading two files.
