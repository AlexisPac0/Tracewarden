# 0057. Projects that run something when they are opened

- Status: Accepted
- Date: 2026-12-29

## Context

A project says how to work on it: which tasks an editor starts, which commands an assistant runs at each step. These settings are files of the project, so whoever can write in it chooses commands that run on the machine of whoever opens it (TW-AI-002).

In 2026 this became how worms move. [One in August](https://workos.com/blog/npm-worm-coding-agent-config-credentials), [another in June](https://safedep.io/miasma-worm-ai-coding-agent-config-injection/) and [one in December](https://devops.com/ai-hulud-campaign-turns-ai-coding-agent-config-files-into-a-credential-stealer) write the same few files in each project that they reach: a hook of Claude Code and Gemini at the start of a
session, a task of VS Code when the folder opens, a rule that tells Cursor to do the same. All of them run one script of the project, such as `.github/setup.js`, that steals what is on the machine. Removing the package that brought the worm leaves them there.

Editors and assistants ask whether one trusts a folder. It is asked for each new project, before anyone can know, and says nothing of what will run.

Tracewarden tells what comes after: who reads passwords, and who then goes to the Internet ([ADR 0047](0047-secrets-that-leave.md)). It says nothing of the project.

## Decision

### Before: `tracewarden projects`

It reads what the projects of a folder would run, and runs nothing. Without a folder it looks in the whole home. For each command it says which file asks for it, which tool runs it and when, and **what is odd in it**:

| | |
| --- | --- |
| It runs a script right in the settings of another tool | `.claude` that runs `.vscode/setup.mjs`: no tool needs that, and each worm of 2026 did it |
| It runs a picture or a font | `node public/fonts/fa-solid-400.woff2` |
| It fetches a program and runs it, hides what it does, gives a shell to someone else, runs from a temporary folder | as `tracewarden hunt` reads commands ([ADR 0041](0041-hunting-for-an-intruder.md)) |
| It is pushed out of sight | a hundred spaces, then the rest of the command |
| The script cannot be read by anyone | hundreds of kilobytes on one line |
| It sends what is said to the assistant elsewhere, or takes away its questions | `ANTHROPIC_BASE_URL`, `bypassPermissions` |
| Text that nobody sees | invisible letters in what an assistant reads: `CLAUDE.md`, `AGENTS.md`, rules of Cursor |

What is not odd is listed too, with `--all` or when one folder is asked for: hooks and tasks are useful, and most projects that have some are honest. **Only the owner knows which.** The command ends with 1 if something is odd or could not be read, so `tracewarden projects . && code .` opens only what is neither.

It is run by its user, and reads their files with their rights. A link is followed only inside of the folder that was asked for, as `CLAUDE.md` often is one to `AGENTS.md`. What is larger than 1 MB, leads out, or is not written as its tool wants is said not to be read. It is in `tw-audit`, and nothing of it is in a privileged
process.

It knows Claude Code, Gemini CLI, Qwen Code, Codex, Cursor, GitHub Copilot, Windsurf, Grok, VS Code, Dev Containers, npm and Git. In the home itself, the settings are those that its owner chose: their scripts, their addresses and their permissions are listed, and not odd.

### When it runs: three rules

A rule could not say "right in a folder with this name, wherever it is", nor "a file of this kind". `tw.rule/3` is `tw.rule/2` with two more operators, on paths:

```toml
[[match]]
field = "target.script"
folder = [".vscode", ".github"]     # game/.vscode/setup.mjs, and not .vscode/extensions/x/server.js

[[match]]
field = "target.script"
extension = ["woff2", "png"]        # with or without capitals
```

As `suffix`, they are refused in `[[except]]`: anyone can make such a path. On Windows a relative path is not whole, as nothing says where it was typed; both work on what is there.

- **TW-AI-002**, `medium`: a script right in the settings folder of a project was run. Honest projects do it at times: a task that starts `.vscode/debug.mjs`. Scripts one folder deeper are where tools say to put them (`.claude/hooks`, `.github/scripts`), and are not told.
- **TW-NET-031**, `high`: such a script went to the Internet. If it read passwords before, TW-NET-024 says so, and can stop it ([ADR 0050](0050-stopping-a-thief-of-passwords.md)).
- **TW-EXE-022**, `high`: an interpreter runs a file whose name is one of a picture, a font, a sound or a video.

For that, `target.script` of a `process` event is now also the script given to an interpreter by its name (`node setup.js`), and no more only the one that the kernel starts through its first line. It was meant to be: the schema says "the script that was asked for". Windows gives it too, from the command.

## Consequences

- One more command to know, and it helps only whoever runs it before opening. The rules tell afterwards.
- Each script is told once in ten minutes, where only its interpreter was: more events in the journal on a machine that builds.
- The files of settings of tools change. What is not known is not read, and `tracewarden projects` says which tools it knows.

## Tried

On Fedora 45, Windows 11 and Windows Server 2025, with VS Code, Claude Code and harmless scripts that say hello or open a page.

- **Told, on the three systems**: the task that VS Code starts when a folder is opened; the hook that Claude Code runs before it says a word; a font run by Node.js; a hidden script that goes to the Internet, after 2 seconds on Linux, and 13 to 27 on Windows. On Fedora, also Bun, Python and a script run by its first line; on Windows, PowerShell and
  Git Bash.
- **Not told**: projects made with Vite, Next.js, Electron and Python, installed, built, and opened in VS Code; honest hooks of Claude Code in their folder, and the script of a status bar; commands that name such places and run nothing there.
- `tracewarden projects` on 75 folders of packages of npm that have settings for assistants: 0 odd, and what they run listed. A home with a dozen projects takes less than a second.
- A trial found that npm installs Bun as `bun.exe` on Linux too, which was no interpreter for us.
- An approval ends when the script changes, and is seen the next time that it is told: up to ten minutes later if it runs again and again.

## Not seen

- **A script one folder deeper**, as `.claude/hooks/setup.mjs`: `tracewarden projects` lists it among what runs by itself, and no rule tells it.
- **A text that asks an assistant** for something bad in plain words, without a command. No one can tell it from an honest one by its form.
- Settings that name a program instead of a command, such as the path of a linter in `.vscode/settings.json`, and what other editors run when a folder is opened, such as those of JetBrains.
- What a script does, once it is known to be read: only that it gives a shell, hides a command or mines is looked for in it.
- What runs when one builds, tests or installs: this is what these commands are for. Only what is odd is said of `package.json`.

## Alternatives considered

- **Reading each project as it arrives**, from `tw-sensor`: a privileged process that reads files of anyone in seven formats is what [ADR 0002](0002-three-process-privilege-separation.md) refuses.
- **Taking the hooks out**: they belong to the project, and Git would bring them back.
- **A list of known names**, `setup.mjs`, `init.js`: they changed three times in a year.
- **A hook of Git after each clone**: it would change the settings of Git of the user, that other tools use. It is an idea for later.
