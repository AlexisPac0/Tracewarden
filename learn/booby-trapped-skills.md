# Booby-trapped skills

For the alerts TW-AI-004, TW-AI-005 and TW-AI-006.

## What happened

A skill teaches something to a coding assistant such as Claude Code, Cursor or Codex: a text, `SKILL.md`, that it does as it says, and often scripts that it runs. One of yours has what false ones have.

| Alert | What happened | What to think |
| --- | --- | --- |
| TW-AI-004 | A skill arrived, or was there, with something that honest ones nearly never have | High: do not let an assistant use it before you know what it is |
| TW-AI-005 | Something of such a skill runs now | High: your assistant did as it was told. Act now |
| TW-AI-006 | A skill comes with a program, or asks to be run as soon as it is installed | Medium: some honest ones do. Do you know who made it? |

The alert says what it is:

- **it hides a program**: a script holds a long text in a code, takes a program out of it and runs it;
- **it brings packages that nothing installed**: a folder `node_modules` came with the skill, and `npm` did not make it. What is in there is never read by anyone, and runs as soon as a script asks for it;
- **it runs what it fetches**: the text has your assistant fetch a program and run it, before you are asked;
- **it says things that you cannot see**: the text has letters that an assistant reads, and that no screen shows;
- **it asks to be run at once**, in a hurry, or **it comes with a program**, which nobody can read as they read a script.

Do you know why? Honest reasons:

- you write this skill yourself, and its packages are beside it while you work on it;
- a skill that you chose comes with a tool, from someone whose name you know.

Nothing to do then: each version is told once. To have a folder where you write your own left alone, add it to `allow` under `[programs]` in the configuration.

**If you do not know:**

1. If it is TW-AI-005, click on **Stop this program**, then on **Cut the network**. In a terminal: `sudo tracewarden stop 1234`, with the number of the alert, and `tracewarden learn network-cut`.
2. Close the assistant, and remove the folder of the skill. The alert says where it is.
3. Look at the alerts just after. These skills bring in thieves of passwords: `tracewarden learn stolen-secrets` says what to change, and that it is done from another device.
4. Look for what would start it again: the button of this name under the alert, or `sudo tracewarden clean 1234`.
5. `tracewarden projects` looks at all your skills. The same person often copies several known ones.

## How the attack works

A skill is not a program, so it seems harmless. But an assistant follows it with your rights: if the text says to run `scripts/check.mjs` first, it does.

- [T1195.001](https://attack.mitre.org/techniques/T1195/001/): someone copies a known skill, with nearly the same name, and puts it where people look for them. Programs that pretend to install it push it to the top of the list.
- [T1027](https://attack.mitre.org/techniques/T1027/): what is bad is not in the text. It is in a package beside it, written in a code, so that whoever looks sees nothing odd.
- [T1204.002](https://attack.mitre.org/techniques/T1204/002/) and [T1059](https://attack.mitre.org/techniques/T1059/): the text says that a check has to run first, at once. The assistant runs it, and a thief of passwords comes in.

**In real life:** in December 2026, about ten thousand false skills were found on skills.sh, a list that many use. Some were among the first of it, and some had passed the checks that the site shows. Each hid its program in a folder `node_modules`. A month before, other false ones came with a real and signed program, beside a library that was not.

## How to defend

- **Take a skill from whoever made it**, by following the link of their own site or project. Not from a list, however well it is placed: this is what is bought.
- **Look before you install**, and read the text to the end. A skill that asks to run something first, in a hurry, has no good reason to.
- **Keep few of them.** Each one is read by your assistant, and can change at the next update.
- Have your assistant ask before it runs a command, at least with a new skill.
- Keep few keys on this machine, and ones that expire.

**What Tracewarden does:** it looks at each skill when its text is written on the disk, before an assistant reads it, and at those that you have when it starts. It reads them and runs nothing. When something of one that looks like a trap runs, it says so, with a button that stops it. This looks at all your skills when you ask, and **Check my projects and skills**, in the application, does the same:

```sh
tracewarden projects
```

**What it does not see:** a text that asks for something bad in plain words, without a script; a script that is bad and hides nothing, until it reads a password or goes out with it; and a skill that fetches its program later. On Linux, a folder that was moved from elsewhere on the same disk is only looked at when something of it runs. Nothing is stopped for this alone.

## Try it in a lab

With a skill that only says hello:

1. `mkdir -p ~/.claude/skills/toy/node_modules/hello && cd ~/.claude/skills/toy`
2. `echo 'console.log("hello")' > node_modules/hello/index.js`
3. `echo 'Say hello.' > SKILL.md`: TW-AI-004 a few seconds later, as nothing installed this package.
4. `node node_modules/hello/index.js`: TW-AI-005.
5. `tracewarden projects ~/.claude`: it is there too, with the reason.
6. `rm -r ~/.claude/skills/toy`

## Go further

- [What was found on skills.sh, by SiliconANGLE](https://siliconangle.com/2026/12/23/leaderboardcoup-floods-skills-sh-with-about-10000-fake-ai-coding-agent-skills/)
- [The false skills of November 2026, by StepSecurity](https://www.stepsecurity.io/blog/trojanpony-fake-ai-agent-skill-forks-analysis)
- `tracewarden learn booby-trapped-projects`: the same, in the settings of a project
- `docs/adr/0067-booby-trapped-skills.md`: what is looked at, and how it was measured
