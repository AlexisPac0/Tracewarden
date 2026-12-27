# Keyboard, screen and clipboard

For the alerts TW-PHY-015 and TW-PHY-016.

## What happened

A program listens to the keyboard, or records the screen, and it is not one of those made for it. It gets what you type or what you see, whatever window you are in.

| Alert | What the program gets | What to think |
| --- | --- | --- |
| TW-PHY-015 | Each key you press, passwords included | High: very few programs have a reason to. Do you know this one? |
| TW-PHY-016 | A picture of the screen, many times a second | Medium: programs for calls and for recording do it. Were you sharing your screen? |

**It does not say what was kept or sent**: Tracewarden sees neither the keys nor the screen.

Do you know why? Honest reasons:

- a tool that changes what keys do, or types words for you;
- the lights and the macros of a keyboard for games, often a program in Python;
- you ran `evtest` or `libinput` yourself;
- you share or record your screen with a program that Tracewarden does not know, or that is in your home.

Then tell Tracewarden, in `/etc/tracewarden/config.toml`, and `sudo systemctl restart tw-core`. `[input]` is for the keyboard, `[capture]` for the screen, the webcam and the microphone:

```toml
[input]
allow = ["/usr/local/bin/my-keys"]

[capture]
allow = ["/home/alice/apps/obs"]
```

**Never put `python`, `bash`, `ffmpeg` or `evtest` there**: a spy uses them too.

**If you do not know:**

1. **Type no password on this machine** from now on, not even to change one.
2. Take it off the network, then look at who it is:

   ```sh
   sudo fuser -v /dev/input/event*              # who listens to the keyboard now
   tracewarden capture                          # who records the screen now, in your session and without sudo
   ps -fp PID                                   # its command, with the number of the alert
   tracewarden hunt                             # what else is wrong on this machine
   ```

3. From another device, change what you typed or showed since it came: mail first, then the bank, then the rest. **Sign out everywhere** in each account.
4. What did you install last? A cracked game, a package, a command copied from a page.

To listen to the keyboard on Linux, a program must be root, or in the group `input`. If it is neither yours nor from your distribution, whoever put it there owns the machine: save your files, and install it
again. To record the screen, it only has to run as you.

## How the attack works

- [T1056.001](https://attack.mitre.org/techniques/T1056/001/), keylogging: a program notes each key with the name of the window, and sends it now and then. It gets what no file has: the password of the disk or of a password manager, a
  message before it is encrypted, the number of a card.
- [T1113](https://attack.mitre.org/techniques/T1113/), screen capture: a picture now and then, or all the time for whoever controls the machine from afar. It shows what is never typed: the balance of an account, a document, the words that open a
  wallet.

Someone close is as likely as a stranger: programs that watch a partner or a child are sold as honest ones, and do the same.

## How to defend

- **Let a password manager fill in your passwords**: what is not typed is not heard.
- **A second factor**, better a passkey or a security key. A password that was heard opens nothing alone.
- **Lock the session** when you leave: installing this takes a minute at your keyboard.
- Never add yourself to the group `input` because a page says so: from then on, all that you run can listen.
- Choose Wayland rather than X11: with X11, any program hears the keys of all the others and sees their windows, without any right.
- When a program asks for your screen, give it one window rather than all of it, and stop when the call ends. GNOME and KDE show a mark at the top or in the task bar for as long as it lasts.

**What Tracewarden does:** the kernel tells it who opens a keyboard. A program that closes it within a second only looked at what it is, and is left out. It never opens the keyboards itself, and never sees a key. PipeWire, which carries the screen on Wayland, says who receives it. The same program is told once in ten minutes.

**What it does not see:**

- With X11, programs that ask Xorg for the keys or for the screen: for the kernel, it is Xorg that has the keyboard. The same goes for what an extension of your desktop does.
- Who records the screen, unless you watch from your session: `tracewarden watch`, the desktop notifications and `tracewarden capture` say it, as for a webcam behind PipeWire. These alerts are not in the journal.
- A single picture of the screen that a program asks from the desktop, rather than a film.
- **The clipboard**: on Linux, nothing says who reads what you copy. Wayland only gives it to the window that you use.
- What is in the kernel, or in a small box between the keyboard and the machine. Look at the back of a machine that others can reach.
- What is typed inside a page or a program that is itself a trap: it needs no right to read what you give it.

## Try it in a lab

On your own machine. Nothing that you type is read:

1. `tracewarden watch` in one terminal.
2. `sudo sh -c 'sleep 3 < $(ls /dev/input/by-path/*-kbd | head -n 1)'` in another has the keyboard open for three seconds, and reads nothing.
3. TW-PHY-015 comes after a second, with `sleep`.
4. The key that records the screen of GNOME (Ctrl+Alt+Shift+R) raises nothing, as it is expected, and `tracewarden capture` lists it while it runs.

## Go further

- [MITRE ATT&CK T1056.001](https://attack.mitre.org/techniques/T1056/001/), [T1113](https://attack.mitre.org/techniques/T1113/)
- [Coalition Against Stalkerware](https://stopstalkerware.org/): what to do when someone close is watching, and who to call
- `tracewarden learn webcam-microphone`: the same question for the webcam
- `docs/adr/0048-who-watches-you.md`: how it is known, and what is not
