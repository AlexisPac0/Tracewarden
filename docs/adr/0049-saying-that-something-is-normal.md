# 0049. Saying that something is normal, with the password of an administrator

- Status: Accepted
- Date: 2026-12-28

## Context

Someone has a small Python script for the shortcuts of their keyboard. TW-PHY-015 is right to tell it: a spy looks the same. It is right the first time, and a nuisance each time after. Whoever sees the same false alert every day stops reading the others.

The lists `allow` of the configuration were the only answer. They take a program or a folder, so for a script they take Python: from then on, any script may listen to the keyboard, a thief's included. And few people edit a file as root.

[ADR 0026](0026-a-desktop-application.md) says that the application only reads, and that a button that acts needs a decision of its own. This is the first.

## Decision

### What is approved: one file, for one thing

An approval names **a program, or a script and the program that runs it**, and gives **one right**, one of the lists of the configuration: `secrets`, `tokens`, `encryption`, `capture`, `input`, `programs`; and since 0.3.0 `wallets` and `sessions`, that `secrets` has in the configuration ([ADR 0055](0055-what-thieves-take-today.md)), `decoys`, which opens nothing real ([ADR 0056](0056-false-secrets.md)), and `mining` ([ADR 0058](0058-mining.md)). A script for shortcuts may listen to the keyboard. It may not read passwords.

- **Where anyone but an administrator can write, the file is approved with its SHA-256.** Once it changes, the approval does not hold any more: the alert comes back, and says that the file is not the one that was approved.
- **Where only an administrator can write**, as in `/usr/bin` or `C:\Program Files`, the path is enough: an update by the system is no reason to ask again.
- Python 3.14 becomes 3.15 without a word, in the same folder of the system.

It is in the list of the rule for all: an event that was approved reaches no rule. It is in the journal all the same.

### What a button cannot approve

What does as it is told does it for a thief too. The application and `tracewarden approve` refuse:

- **An interpreter whose script is not known**: it would be all scripts.
- **Tools that everyone has and that thieves use**: `cat`, `curl`, `tar`, `ffmpeg`, `sqlite3`, what is in `C:\Windows`…
- **A script that wants passwords, or to encrypt files.** Python runs what `PYTHONPATH` and other settings say before the script. Whoever runs as the user can borrow an approval in this way: too little for what cannot be taken back.
- **A program without a path**, in memory or in a folder that changes each time, or whose path cannot be shown as it is.
- **Becoming root in an odd way, and a shell given to another machine**: nothing makes these normal.
- **What a program did after something else** ([ADR 0047](0047-secrets-that-leave.md)): the first alert, about what it read, is the one to approve.

The lists of the configuration still can, for whoever knows why. The refusal says where.

### Who approves: an administrator, with the password that they have

The list is `/etc/tracewarden/approvals.json`, or `C:\ProgramData\Tracewarden\approvals.json`: only an administrator can write it. `tracewarden approve` does.

- **On Linux, the application starts this command with `pkexec`.** The desktop asks for the password in a window of its own, which shows the whole command. The application never sees the password. It is asked each time.
- **On Windows, it starts it through UAC**, then a window of the command itself, with its rights, says what is about to be approved: UAC only names the program. An administrator clicks and types nothing, as everywhere on Windows. Someone else types the password of one.

**No password of our own, so no reset by mail.** One would have to be kept on this machine, where an administrator can read or replace it, and a reset would take a server and an address: Tracewarden has neither, and sends nothing. Whoever forgot the
password of the machine resets it as for the rest of it.

The page of the application gives the number of an alert, and nothing else. The Rust side asks `tw-core` what the alert is about, and passes that on.

### Who compares

- `tw-sensor` takes the SHA-256 of the approved files that an event names, and puts it in the event as `seals`. It is the one that can read them. It compares nothing, and reads no other file; one that became a device or a pipe is not opened. For this, it
  reads the list, the one thing that it parses: only root can have written it, and it is checked first.
- `tw-core` compares. It reads the list again when it changes: nothing to restart. A list that is broken, or that others can write, approves nothing, and `tracewarden status` says it.
- Each `file` event says which script opened the file, `target.script`, as those on programs do.

`seals` and `target.script` are in `tw.event/3`, which is open until 0.2.0.

### No approval goes unseen

TW-SELF-012 tells each change of the list on Linux. The application shows the list, with the date of each, and takes one back with the same password.

## Consequences

- Python scripts, AppImages and tools of one's own stop being a daily false alert, one by one, and stay watched for the rest.
- A large approved program is read whole after each of its changes. Below a megabyte, it is read each time that an event names it: a few milliseconds.
- **An approval covers the file, not what it loads.** A script that imports a module next to it, or a program whose library is replaced, stays approved. Whoever already runs as the user can use that. The sheets say it.
- Between the start of a program and the reading of its file, someone can swap them. The same person could wait for the approved one, and borrow it.
- On Windows, the record of a file that was opened does not say which script Python ran. Since 0.3.0, `tw-core` remembers it from the record of its start, with its seal. A script typed without its folder, as `python x.py`, is not known: that record does not say in which folder. It cannot be approved there.
- What is approved is the file as it is when the password is typed, not as it was when the alert came.

## Alternatives considered

- **A whole interpreter, or a whole folder**: what the configuration does. Too much for one click.
- **Learn what is usual by itself**: a spy that was there first would be usual.
- **An approval without a password**: a program of the user could then approve itself.
- **Ask `tw-act` to write the list**: it would need to know who asks, and a password. `pkexec` and UAC know both.
- **Signatures of programs**: few small tools have one on Windows, and none on Linux.
