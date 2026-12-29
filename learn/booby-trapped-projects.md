# Booby-trapped projects

For the alerts TW-AI-002, TW-NET-031 and TW-EXE-022.

## What happened

A project that you opened ran a script of its own, from a place where nobody looks: among the settings of an editor or of a coding assistant, or in a file that pretends to be a picture.

| Alert | What happened | What to think |
| --- | --- | --- |
| TW-AI-002 | A script right in `.vscode`, `.github`, `.claude` or the like was run | Medium: some projects do it for good reasons. Read the script |
| TW-NET-031 | Such a script went to the Internet | High: it can take your keys away, or bring something in |
| TW-EXE-022 | Node.js, Python or a shell ran a picture, a font, a sound, a video or a PDF | High: nobody has an honest reason to |

Do you know why? Honest reasons, for the first two:

- you wrote this script, or your team did, to start or to debug the project;
- the project was made from a model that puts one there, as some for Electron do with `.vscode/.debug.script.mjs`.

Then click on **It is normal** under the alert, in the application, or run `sudo tracewarden approve 1234`, with its number. This script may then do it, and no other. The alert comes back if the file changes, for instance after a `git pull`.

**If you do not know:**

1. Close the editor and the assistant, and do not open this project again.
2. If it went to the Internet, cut the network: `tracewarden learn network-cut`.
3. Look at the alerts just after: such a script goes for the tokens of npm, GitHub and clouds first. `tracewarden learn developer-tokens` says how to replace them, from another device. Replace them all if one was read.
4. **Look at your own projects too**, with `tracewarden projects`. A worm writes the same files in each one that it can change, and sends them with your account: look for commits that you did not make.
5. Removing the package that brought it is not enough. These files stay, and run again the next time the folder is opened.

## How the attack works

A project tells tools how to work on it. An editor can start a task when its folder is opened, and an assistant can run a command when a session starts. It is useful, and it is written in files of the project: whoever can write in it chooses what runs on your machine.

- [T1195.001](https://attack.mitre.org/techniques/T1195/001/): someone puts a few files in a project that others trust, often with the stolen account of one who works on it.
- [T1059](https://attack.mitre.org/techniques/T1059/): the next one who opens it runs them. `.vscode/tasks.json` asks for it with `"runOn": "folderOpen"`, `.claude/settings.json` and `.gemini/settings.json` with a hook called `SessionStart`.
- [T1036.008](https://attack.mitre.org/techniques/T1036/008/): the program is in a file that nobody opens to read it, such as a font.

**In real life:** in 2026, several worms spread this way among projects of GitHub, hundreds at a time. Each wrote settings for Claude Code, Gemini, Cursor and VS Code, that all ran one script of the project. It took the keys of whoever opened it, and used them to write in their projects.

## How to defend

- **Say no when an editor asks whether you trust a folder**, as long as you have not looked at it. VS Code runs no task then, and you can still read everything.
- **Look before you open** what comes from someone you do not know. This lists what would run by itself, and runs nothing:

  ```sh
  tracewarden projects ~/Downloads/game     # one project, or a folder that has several
  tracewarden projects                      # all those of your home
  ```

  **Check my projects**, in the application, does the second one. Both say what is odd: a script hidden among settings, a picture run as a program, a command that fetches another one, hides what it does or is pushed off the screen, letters that nobody sees in what an assistant reads. `tracewarden projects . && code .` opens VS Code only if there is nothing of the kind.
- Ask for two people to accept a change in the projects that you share, and look at those that touch these folders as you would look at code.
- Give your assistant no right to run commands without asking, in a project that is not yours.
- Keep few keys on this machine, and ones that expire.

**What Tracewarden does:** it knows which script Python, Node.js or a shell was given, and tells these. Nothing is stopped for it alone. If the script reads the passwords of your browser and goes to the Internet, that can be: `tracewarden learn secrets-that-leave`.

**What it does not see:** a script one folder deeper, such as `.claude/hooks/setup.mjs`, as this is where honest ones are; a command written whole in the settings, without a script, unless the command itself is suspicious; a text that asks an assistant for something bad, in plain words; and a script right in your own `~/.claude` or `~/.codex`, where the
script of your status bar often is. On Windows, a script typed without its folder cannot be approved, as nothing says where it is.

## Try it in a lab

On your own machine, with a script that only says hello:

1. `mkdir -p /tmp/toy/.vscode && cd /tmp/toy`
2. `echo 'print("hello")' > .vscode/setup.py`
3. `python3 .vscode/setup.py`: TW-AI-002 at once in `tracewarden watch`, with the path of the script.
4. `cp .vscode/setup.py logo.png && python3 logo.png`: TW-EXE-022.
5. `tracewarden projects /tmp/toy`: nothing, as nothing asks to run it. Then `mkdir .claude`, and `echo '{"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "python3 .vscode/setup.py"}]}]}}' > .claude/settings.json`: it is told now.
6. `rm -r /tmp/toy`

The same script is told once in ten minutes.

## Go further

- [How these worms stay in the settings of assistants, by WorkOS](https://workos.com/blog/npm-worm-coding-agent-config-credentials)
- [The one of December 2026, by DevOps.com](https://devops.com/ai-hulud-campaign-turns-ai-coding-agent-config-files-into-a-credential-stealer)
- [Workspace Trust of VS Code](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust)
- `docs/adr/0057-booby-trapped-projects.md`: what is told, and why so little is
