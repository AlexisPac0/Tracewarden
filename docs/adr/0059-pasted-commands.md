# 0059. Commands that pages have people paste

- Status: Accepted
- Date: 2026-12-30

## Context

A page says that something went wrong, or asks to prove that one is no robot: open this window, paste, press Enter. The command was put in the clipboard by the page, and fetches a thief of passwords. This is called ClickFix ([T1204.004](https://attack.mitre.org/techniques/T1204/004/)). It needs no flaw, and no file that a browser or an antivirus would look at: the user does it all.

Honest tools are installed the same way. `curl https://sh.rustup.rs | sh` is on the page of Rust, and `irm https://astral.sh/uv/install.ps1 | iex` on the one of uv. An alert for all of them would be turned off, and an alert for none would miss the way in that is most used today.

What each system says:

- **Linux**: `sh` starts without any argument. Nothing in that says what it runs.
- **Windows**: the whole command is in the log of programs that start, if it was pasted in Win+R or in the bar of a folder. Pasted in a window of PowerShell that is open, it starts nothing, and no log says it.

## Decision

### Two alerts

- **TW-EXE-025**, `high`: a command that no honest page gives. It hides what it runs (`base64 -d | sh`, `-EncodedCommand`), it leads to an address in digits, or it says after a `#` that one is no robot.
- **TW-EXE-024**, `medium`: a script was fetched and run at once, from anywhere else. The alert says from where, which is the one thing to check. The places of about thirty well-known tools are left out, by their exact name; for GitHub, with whose project it is.

What is fetched from this machine or from the house is not told, and neither is what happens in a container: images are often made this way.

### On Linux

The program in the kernel ([ADR 0027](0027-which-programs-start.md)) now says which pipes a program has as input and output. `tw-sensor` remembers for two minutes the programs that fetch, decode or pass on. When an interpreter starts without a script, the pipes lead back to them: `target.input` of its event is the whole line, such as `curl -s https://… | base64 -d`.

For `sh -c "$(curl …)"` there is no pipe left. The shell that starts `sh` is the one that started `curl` a moment before, and the text has the shape of a script. `sudo` in between is followed.

What the line says is read in `tw-core`.

### On Windows

- The log of programs that start: a command line, `mshta`, `msiexec` and the like, started by the desktop or by a browser, that fetches something. Honest shortcuts name a file.
- **What is typed in PowerShell**: it writes each line in a file of the user as soon as it is typed, for the arrow keys. `tw-sensor` looks at the new ones every three seconds. People type passwords there. So this is the one place where the sensor judges by itself: only a line that fetches and runs, or that hides what it does, leaves it.
- More ways of the tools of Windows are known to TW-WIN-009: `finger`, `nslookup`, `msiexec` from the web, a shared folder reached through the web, `curl` that writes to `cmd`.

## Consequences

- It comes once the command runs: the alert says what to do next, it does not prevent it. The alerts about what thieves read and send come after it.
- Someone who installs a little-known tool gets a medium alert. It is the good moment to look at the address.
- The kernel part only adds two numbers. It was tried on Linux 6.8 and 7.0.

## Not seen

- `eval "$(curl …)"` and `. <(curl …)`: the shell that is open runs it by itself, and starts nothing.
- What is fetched in a file, then run by another command. In one line of PowerShell it is told; elsewhere, `/tmp` is by TW-EXE-005, and what the program does by the others.
- PowerShell without its history: turned off by the user, or in a window without it.
- What is pasted in `cmd`, unless it starts one of the tools that are known.

## Alternatives considered

- **Watching the clipboard**: it would mean reading all that people copy. See [ADR 0048](0048-who-watches-you.md).
- **Reading the history of `bash`**: it is written when the window closes, and only by default.
- **Turning on the logs of PowerShell**: they write whole scripts, passwords included, in a log that others read.
- **Stopping the command**: it takes a moment, and rustup would be stopped as well. A button may come.
