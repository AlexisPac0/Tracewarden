# 0048. Who listens to the keyboard, records the screen and reads what is copied

- Status: Accepted
- Date: 2026-12-27

## Context

What steals passwords also listens to the keyboard, takes pictures of the screen and reads each copy, as passwords go through all three. So do the programs sold to watch a partner. Tracewarden tells who opens the webcam and the microphone
([ADR 0023](0023-webcams-and-microphones.md)), and said nothing of these.

Honest programs do the same: shortcuts, braille, calls, a history of copies. And we must not become what we look for: **the keys, the picture and the text never come to us**, only who asked for them.

What each system says of it, tried on Fedora 45, Windows 11 and Windows Server 2025:

| | Linux | Windows |
| --- | --- | --- |
| Keyboard | The kernel says who opens `/dev/input/event*` and `/dev/hidraw*` | A source of events of the desktop (`Win32k`) says who asks for the keys |
| Screen | On Wayland, PipeWire carries it, and knows who receives it | Another one says who starts to record it |
| Clipboard | Nothing. Wayland gives it to the window in front only | The same source as the keyboard says who reads it, and when |

## Decision

### Three more kinds of secrets, in `tw.event/3`

An event says `target.secret` is `keyboard`, `screen` or `clipboard`, as it says `camera`. `tw.event/2` was published with 0.1.0 and does not change: version 3 is the same with these three. Journals of the first two stay readable, and tests of rules may be of
version 2 or 3.

### Linux: the keyboard, in `tw-sensor`

`fanotify` tells who opens a keyboard, as for a webcam, with three differences:

- **Which device is a keyboard** is read in `/sys`: it has Escape, the digits and the first letters. A mouse and a power button are left alone.
- **Who closes it within a second only looked at what it is**: udev, `libinput`, whatever looks for a security key. Who still has it, or opens it again and again, listens.
- **Who had it before the sensor started is told too**: a keyboard stays open for days, where a webcam is opened for each call.

The service may now read the inputs (`char-13`, `char-hidraw`) in the eyes of systemd, or the kernel would not tell it about them. It never opens one: it holds them with `O_PATH`, which reads nothing. This is a
right that a keylogger would want, and it goes to the one process that already reads every file ([ADR 0022](0022-who-reads-secrets.md)).

### Linux: the screen, in the session

As for the webcam behind PipeWire, only the user can ask. `tracewarden capture`, the notifications and the application say who receives what the desktop gives. A picture is one of the screen when the kernel says that GNOME, KDE or a portal gives it. These alerts
are not in the journal, for the reasons of ADR 0023.

### Windows: a trace

Windows writes both sources in a file for whoever asks (`logman`, which comes with it), and the script of the sensor reads it every three seconds. No driver, no code of ours in other programs.

- **What is in it is who, not what**: numbers of processes, and the number of a copy.
- A file that reaches 256 KB gives way to a second one, started before the first is stopped: nothing is missed between the two.
- It is read from its start each time. The time to the next look is a hundred times what the last one took.
- Someone with rights can end the trace. It is looked at every two minutes, started again, and written in the log.
- **A paste is not a theft**: a program is told once it read five copies in ten minutes, each within a second of the copy.

### Four rules

- **TW-PHY-015**, high: a program listens to the keyboard.
- **TW-PHY-016**, medium: a program records the screen.
- **TW-PHY-017**, medium, Windows: a program reads all that is copied.
- **TW-PHY-018**, high, Windows: a script does one of the first two, from Python, Node or PowerShell in `Program Files`.

On Windows, `Program Files` is left out of the first three. Hundreds of programs there have shortcuts, and only an administrator writes in it. Known ones in the folder of a user are named one by one, and so are the folders of games. The owner adds others in
`[capture] allow` for the screen, and in the new `[input] allow` for the keyboard and the copies: a program for calls has no reason to hear the keys.

## Consequences

- **It says that a program can, not that it steals.** The sheet says so, and what to do.
- On Linux, a tool for keys written in Python is told as `python3`, and cannot be allowed alone.
- An installer that is given the rights of an administrator can put a spy in `Program Files`. Other rules may see it: what starts with the session, who goes to the Internet.
- `tw-sensor` starts `logman`, and Windows shows a trace called `TracewardenTrace0` or `1`.

## Measured

With programs made for this, which keep and send nothing, on Fedora 45, Windows 11 and Windows Server 2025, in virtual machines:

- Fedora: `sleep` and `python3` with a keyboard open, by `event*` and by `hidraw*`, as root and in the group `input`, before the sensor started and after: all told, in 1 to 4 seconds. The screen asked from GNOME directly, and through the portal: named at once.
- Fedora, honest use: udev that looks at all again, `libinput`, `evtest` that lists, the search for security keys, braille, a session that ends and another, a keyboard that is plugged in, and the recorder of GNOME. No alert. `systemd`, `systemd-logind` and
  `gnome-shell` are all that listen there.
- Windows: keys asked in two ways, one of them for a second only, each copy read, the screen taken by Python in the folder of a user and in `Program Files`: all told, in 2 to 17 seconds with the copies made, and up to 28 for the screen, where Python has to start first.
- Windows, honest use: Edge, Chrome, Notepad, the settings, the keyboard on the screen, ten copies, three pastes. No alert. PowerToys, AutoHotkey, Ditto and the history of Windows do listen, and are left out by the rules.
- A trace that someone ends is back in about a minute. One of a sensor that was killed is taken over by the next.
- The trace costs between 0.1 and 0.5 % of one processor, typing or not, on top of the 1 to 4 % that the script already took. Two runs on each Windows, two minutes for each case.

## Not seen

- With X11, programs that ask Xorg: any of them can, without any right. Wayland is the answer.
- On Linux, a single picture that a program asks from the desktop, what an extension of the desktop does, and the clipboard.
- On Windows, older ways to take the screen or to ask for keys: these sources say nothing of them. Nor who listened before the sensor started.
- What is in the kernel, or in a box on the cable.

## Alternatives considered

- **Listening too, to see who else does**: a keylogger to find keyloggers. Never.
- **eBPF on the inputs**: says the same as `fanotify`, with more to maintain.
- **Reading the trace as it comes**, without a file: calls of Windows from Rust, so `unsafe`, or a library that has it. The file costs a few seconds of delay.
- **The accessibility settings, or the list of windows**: they say who could, for a few programs only.
