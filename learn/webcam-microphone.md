# Webcam and microphone

For the alert TW-PHY-006.

## What happened

A program opened the webcam or the microphone, and it is not one of those made for it. The alert names the program, and says
`camera` or `microphone`.

Do you know why? Honest reasons:

- you use a program for calls or for recording that Tracewarden does not know, or that is in your home;
- you ran `ffmpeg`, `arecord` or a script yourself;
- the login by face (Howdy) looks at you each time you unlock.

Then click on **It is normal** under the alert, in the application, or run `sudo tracewarden approve 1234`, with its number. This program or this script may then do it, and nothing else, until its file changes. For a whole folder, write it in `/etc/tracewarden/config.toml`, then `sudo systemctl restart tw-core`:

```toml
[capture]
allow = ["/home/alice/apps/obs"]
```

**Never put `python`, `ffmpeg`, `bash` or `gst-launch-1.0` there**: a spy uses them too.

**If you do not know**, cover the webcam, take the machine off the network, then look at who it is:

```sh
tracewarden capture                          # who uses them now, in your session and without sudo
sudo fuser -v /dev/video* /dev/snd/pcm*c     # who has them open, for every user
ps -fp PID                                   # its command, with the number of the alert
tracewarden watch                            # what else happened at that time
crontab -l; ls ~/.config/autostart ~/.config/systemd/user
```

If it is a program that you did not install, someone else has been in. It reads your files as easily as it films: change your
passwords from another device, and see `tracewarden learn stolen-secrets`.

## How the attack works

A program that runs as you may film you: a Linux desktop asks nobody. What runs is what for any theft: a package, a cracked game,
a command copied from a page.

- [T1125](https://attack.mitre.org/techniques/T1125/): the webcam. Tools for remote control have a button for it. What is taken is
  used to threaten, or to know who works there and when.
- [T1123](https://attack.mitre.org/techniques/T1123/): the microphone, which has no light.

The light of a webcam is only as good as its maker. In 2013, two researchers turned on the webcam of older MacBooks without it.

**A mail that says "I filmed you" with an old password of yours is a bluff**, sent to millions. The password comes from the leak of
a site. Change it where you still use it, and do not pay.

## How to defend

- **Cover the webcam** when you do not use it. No program goes through tape.
- Many laptops have a key or a switch that cuts the webcam or the microphone.
- Install programs for calls from Flatpak, or use them in the browser, which asks you for each site.
- A webcam you never use can be turned off for good: `echo "blacklist uvcvideo" | sudo tee /etc/modprobe.d/no-webcam.conf`,
  then restart.

**What Tracewarden does:** the kernel tells it who opens these devices, and PipeWire for whom it does. It never opens them itself. The
same program is told once in ten minutes.

**What it does not see:**

- **Programs that go through PipeWire, unless you watch from your session**: Firefox on Fedora, and nearly all that record sound.
  For the kernel, it is PipeWire that has the device. `tracewarden watch` and the desktop notifications name them, and
  `tracewarden capture` when you ask. These alerts are not in the journal, so `tracewarden status` does not show them.
- Who is behind the PulseAudio side of PipeWire, for sure: it only knows what the program says of itself. `tracewarden capture`
  writes "by its own word", and a spy can give the number of your browser.
- What an expected program does: a site you gave the webcam to is the browser.
- On Windows, a program that knows about it: Tracewarden reads there what Windows writes for its own settings, in your session, and a program that runs as you can
  change it.
- Whether it films, or only looks at what the webcam can do: opening is all that is known.

## Try it in a lab

On your own machine, with a webcam:

1. `tracewarden watch` in one terminal.
2. `python3 -c 'import time; f = open("/dev/video0"); time.sleep(1)'` in another: TW-PHY-006 at once, with `python3` and `camera`.
   This opens the webcam and takes no picture.
3. `arecord -d 1 -D hw:0 /dev/null` records one second of sound for nobody. If it says that the device is busy, PipeWire has it.
4. `timeout 5 parecord /dev/null`: TW-PHY-006 with `/usr/bin/pacat`, through PipeWire. While it runs, `tracewarden capture` lists it.
5. A video call in your browser: no alert, as browsers are expected, and `tracewarden capture` lists it.

## Go further

- [MITRE ATT&CK T1125](https://attack.mitre.org/techniques/T1125/), [T1123](https://attack.mitre.org/techniques/T1123/)
- [iSeeYou: Disabling the MacBook Webcam Indicator LED](https://www.usenix.org/conference/usenixsecurity14/technical-sessions/presentation/brocker)
- `docs/adr/0023-webcams-and-microphones.md`: how it is known, and what is not
