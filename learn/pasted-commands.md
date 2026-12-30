# Commands that pages have you paste

For the alerts TW-EXE-024 and TW-EXE-025.

## What happened

A command fetched a program and ran it at once, or hides what it runs.

| Alert | What happened | What to think |
| --- | --- | --- |
| TW-EXE-025 | The command hides something, leads to an address in digits, or says that you are no robot | High: it is a trap, unless you wrote it yourself |
| TW-EXE-024 | A script was fetched and run at once, from a place that Tracewarden does not know | Medium: is it the site of the tool that you wanted? |

**Did a page ask you to?** To prove that you are human, to repair the sound of a meeting, to open a document: no honest page asks to open a terminal, Win+R or the bar of a folder, and to paste. Then act now, **from another device**:

1. Cut the network of this machine, with the button of the application or with `tracewarden internet off`: `tracewarden learn network-cut`. If the command still runs, **Stop this program**, under the alert, stops it with what it started.
2. **Change your passwords**, the one of your mail first, then your bank. Log out everywhere: a thief that has your cookies needs no password. `tracewarden learn stolen-secrets` has the whole list.
3. Look for what stays: `sudo tracewarden hunt` shows what starts by itself.
4. If you have a backup from before, installing the system again is the surest way.

**Did you install a tool?** Look at the address that the alert gives, letter by letter: `example.com`, and not `examp1e.com`. If it is the site of the maker, all is well.

## How the attack works

- [T1204.004](https://attack.mitre.org/techniques/T1204/004/): it is called **ClickFix**. The page puts the command in what you copied, without showing it. You only see "press Windows and R, then Ctrl and V, then Enter".
- It needs no flaw, and the antivirus sees no file: **you** started it, with the tools of the system.
- [T1027.010](https://attack.mitre.org/techniques/T1027/010/): the command hides itself. `base64 -d` makes it unreadable, and a long line of spaces pushes it out of sight. At the end, a text such as `# I am not a robot` is all that you see.
- Next comes a thief of passwords, that is done in a minute.

**In real life:** Microsoft says that between July 2024 and June 2025 it was the first way into the companies that it helped, before mail. In 2026 it also came for Linux and macOS, from false pages of tools that people look for, coding assistants among them.

## How to defend

- **Never paste what you did not read.** Paste it in an editor first: what is after the first line, or far to the right, shows there.
- **Go to the site by yourself**, and not through an advertisement or the answer of an assistant: false pages buy the first place.
- Take tools from your distribution, from `winget` or from the Microsoft Store when they are there.
- On Windows, the terminal warns when you paste several lines. Leave this on.

**What Tracewarden does:** on Linux, it sees which command gives a shell its program, whatever `sudo` or `tee` is in between. On Windows, it reads the commands that the desktop or a browser starts, and what is typed in PowerShell. People type passwords there, so only a line that fetches and runs something, or that hides what it does, is ever kept.
About thirty well-known tools, such as Rust, Docker, uv or Homebrew, raise no alert.

**What it does not see:** `eval "$(curl …)"`, which the open shell runs by itself, and a command written in a way that is not known here. The alert comes once the command runs: it tells you to act, and prevents nothing. A line typed in PowerShell cannot be stopped from its alert: close the window.

## Try it in a lab

On your own machine. These commands only write a word, or nothing:

1. On Linux, `echo ZWNobyBoZWxsbwo= | base64 -d | bash`: TW-EXE-025 at once in `tracewarden watch`.
2. `curl -fsS https://example.com/nothing | bash`: TW-EXE-024, with `example.com`. This page does not exist, so nothing runs.
3. On Windows, in PowerShell: `powershell -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIABoAGkA`, and TW-EXE-025 comes a few seconds later.

## Go further

- [ClickFix](https://en.wikipedia.org/wiki/ClickFix), on Wikipedia: where it comes from, and what it looks like
- [Malicious copy and paste](https://attack.mitre.org/techniques/T1204/004/), in the list of MITRE, with the groups that use it
- `docs/adr/0059-pasted-commands.md`: how each system says it, and why most lines are forgotten
