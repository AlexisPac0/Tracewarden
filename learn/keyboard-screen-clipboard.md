# Keyboard, screen and clipboard

For the alert TW-PHY-015.

## What happened

A program listens to the keyboard: each key that you press goes to it as well, whatever window you type in. It is not one of those made for it.

| Alert | What the program gets | What to think |
| --- | --- | --- |
| TW-PHY-015 | Each key you press, passwords included | High: very few programs have a reason to. Do you know this one? |

**It does not say what was kept or sent**: Tracewarden never sees the keys either.

Do you know why? Honest reasons:

- a tool that changes what keys do, or types words for you;
- the lights and the macros of a keyboard for games, often a program in Python;
- you ran `evtest` or `libinput` yourself.

Then tell Tracewarden, in `/etc/tracewarden/config.toml`, and `sudo systemctl restart tw-core`:

```toml
[input]
allow = ["/usr/local/bin/my-keys"]
```

**Never put `python`, `bash` or `evtest` there**: a spy uses them too.

**If you do not know:**

1. **Type no password on this machine** from now on, not even to change one.
2. Take it off the network, then look at who it is:

   ```sh
   sudo fuser -v /dev/input/event*              # who listens now
   ps -fp PID                                   # its command, with the number of the alert
   tracewarden hunt                             # what else is wrong on this machine
   ```

3. From another device, change what you typed since it came: mail first, then the bank, then the rest. **Sign out everywhere** in each account.
4. What did you install last? A cracked game, a package, a command copied from a page.

To listen to the keyboard on Linux, a program must be root, or in the group `input`. If it is neither yours nor from your distribution, whoever put it there owns the machine: save your files, and install it
again.

## How the attack works

- [T1056.001](https://attack.mitre.org/techniques/T1056/001/), keylogging: a program notes each key with the name of the window, and sends it now and then. It gets what no file has: the password of the disk or of a password manager, a
  message before it is encrypted, the number of a card.

Someone close is as likely as a stranger: programs that watch a partner or a child are sold as honest ones, and do the same.

## How to defend

- **Let a password manager fill in your passwords**: what is not typed is not heard.
- **A second factor**, better a passkey or a security key. A password that was heard opens nothing alone.
- **Lock the session** when you leave: installing this takes a minute at your keyboard.
- Never add yourself to the group `input` because a page says so: from then on, all that you run can listen.
- Choose Wayland rather than X11: with X11, any program hears the keys of all the others, without any right.

**What Tracewarden does:** the kernel tells it who opens a keyboard. A program that closes it within a second only looked at what it is, and is left out. It never opens the keyboards itself, and never sees a key. The same program is told
once in ten minutes.

**What it does not see:**

- With X11, programs that ask Xorg for the keys: for the kernel, it is Xorg that has the keyboard. The same goes for what an extension of your desktop does.
- What is in the kernel, or in a small box between the keyboard and the machine. Look at the back of a machine that others can reach.
- What is typed inside a page or a program that is itself a trap: it needs no right to read what you give it.

## Try it in a lab

On your own machine. Nothing that you type is read:

1. `tracewarden watch` in one terminal.
2. `sudo sh -c 'sleep 3 < $(ls /dev/input/by-path/*-kbd | head -n 1)'` in another has the keyboard open for three seconds, and reads nothing.
3. TW-PHY-015 comes after a second, with `sleep`.

## Go further

- [MITRE ATT&CK T1056.001](https://attack.mitre.org/techniques/T1056/001/)
- [Coalition Against Stalkerware](https://stopstalkerware.org/): what to do when someone close is watching, and who to call
- `tracewarden learn webcam-microphone`: the same question for the webcam
- `docs/adr/0048-who-watches-you.md`: how it is known, and what is not
