# Install

Tracewarden is young. It watches and warns, and stops one thing without being asked: [a tool that lets someone else control this machine](#someone-else-uses-your-pc). The versions are on [this page](https://github.com/AlexisPac0/Tracewarden/releases/latest), with what is new in each.

Fedora has [a package](#on-fedora-with-a-package), and Windows [an installer](#on-windows). Elsewhere, it needs Linux with systemd and journald (Debian, Ubuntu, Arch...), and is
built [from the sources](#install-or-update-from-the-sources), with [rustup](https://rustup.rs) and `clang` (`sudo dnf install clang`, or `sudo apt install clang`).

## On Windows

Windows 10 or 11, on a PC with an Intel or AMD processor.

### With the installer

Nothing to compile. Take `tracewarden-setup-….exe` on the page of the [latest version](https://github.com/AlexisPac0/Tracewarden/releases/latest), open it and follow it.

**Windows warns that it does not know this program**: it does not have the certificate that Windows asks for ([ADR 0038](adr/0038-installer-of-windows.md)). *More info*, then *Run anyway*, only if the file comes from that page. To be sure of
it, [check it](#check-what-you-downloaded).

The same way updates it. To remove it: the settings of Windows, Apps, Tracewarden.

### If Defender stops it

Microsoft Defender takes two programs of 0.3.0, 0.4.0 and 0.5.0, `tw-core.exe` and `tw-sensor.exe`, for a thief: `Trojan:Win32/Cryware.B` (seen on 31 December 2026, on Windows 11). It finds 0.1.0 and 0.2.1 clean. These two hold the list of the wallets that
thieves look for, because that is what they guard (TW-FIL-021). Nothing is hidden or changed to get past Defender, and the installation never asks it to look away.

**Do not turn Defender off for Tracewarden.** Remove it in the settings of Windows, Apps, then install [0.2.1](https://github.com/AlexisPac0/Tracewarden/releases/tag/v0.2.1): your settings are kept. Then [tell us](https://github.com/AlexisPac0/Tracewarden/issues), with the version of the signatures, that Windows Security shows under
*Virus & threat protection*.

### From the sources

With [rustup](https://rustup.rs) and [Git](https://git-scm.com), in a terminal of an administrator:

```powershell
cargo build --release -p tw-core -p tw-sensor -p tw-act -p tw-cli
npm --prefix app ci                                      # the application, with Node.js 22 or later
npm --prefix app run app
powershell -ExecutionPolicy Bypass -File packaging\windows\install.ps1
```

`cargo` needs the C++ tools of Visual Studio, that rustup offers to install. Without the two lines of `npm`, there is no application, and the rest works.

### What it does

This starts three services, now and with the machine:

| Service | Runs as | Does |
| --- | --- | --- |
| `TracewardenCore` | an account of its own, which can do nothing else | detects, keeps the journal, answers `tracewarden` |
| `TracewardenSensor` | Windows itself, which alone reads all of the event log | forwards the event log |
| `TracewardenAct` | Windows itself, to look at any program | says which program it would have ended, or ends it if you asked for it |

A notification shows each alert, now and at each login. A click opens the application on it. **Tracewarden** is also in the Start menu. In a new terminal:

```powershell
tracewarden status
tracewarden audit                                        # as an administrator
tracewarden capture                                      # who films or listens now
```

**Who may see the alerts** is whoever is at the screen during the installation. For someone else, from the sources: `install.ps1 -User NAME`.

**The installation asks Windows to write more in its event log**: each program that starts with its command, each login, and who opens the passwords
of your home or changes about 200 of your files, which get an audit rule
([ADR 0032](adr/0032-event-log-of-windows.md)). A command can hold a password; only administrators read that log.

**It also asks the firewall of Windows to write which program goes to which address**, in `C:\ProgramData\Tracewarden\firewall`: 1 MB at most, that only administrators read
([ADR 0040](adr/0040-who-goes-to-the-internet-on-windows.md)). If the firewall is off, or replaced by the one of another antivirus, this is not watched, and `sensor-state\tw-sensor.log` says so.

`install.ps1 -Remove` removes the programs and the services, and Windows and its firewall write what they did before. The configuration and the journal stay in
`C:\ProgramData\Tracewarden`.

What works there: logins, new accounts, services and tasks, suspicious commands, the antivirus, emptied logs, who opens passwords and keys, files that a ransomware encrypts, the webcam and the
microphone, who listens to the keyboard, records the screen or reads all that you copy, what is plugged into USB, the ports that open, the programs that go to the Internet, the notifications, the application and the audit. A ransomware or a thief of passwords is only named at first: `tracewarden pauses`, and [how to have it ended](#thieves-of-passwords). Not yet: bans. If something is wrong, the logs are `state\tw-core.log`,
`sensor-state\tw-sensor.log` and `act-state\tw-act.log` in that folder.

## On Fedora, with a package

Nothing to compile. The page of the [latest version](https://github.com/AlexisPac0/Tracewarden/releases/latest) has the command to copy. Or take both `.rpm` files there, then:

```sh
sudo dnf install ./tracewarden-*.rpm
```

It has the application, and starts at once: go on with [your own user](#for-your-own-user). It takes the place of what `install.sh` put there. The same command updates it, and `sudo dnf remove tracewarden` removes
it. For Fedora 44 and later. On a server, install `tracewarden-0*.rpm` alone, without the application.

To be sure of where the files come from, [check them](#check-what-you-downloaded).

## Check what you downloaded

Each file of a version is signed by [Sigstore](https://www.sigstore.dev): made by the public workflow of this repository, from the commit of that version ([ADR 0046](adr/0046-versions.md)). With the
[command line of GitHub](https://cli.github.com), on both systems:

```sh
gh attestation verify FILE --repo AlexisPac0/Tracewarden
```

## A build between two versions

The packages of each commit are on [this page](https://github.com/AlexisPac0/Tracewarden/actions/workflows/package.yml?query=branch%3Amain), in the latest green line, under **rpm** and **windows**. GitHub asks to be logged in. They are not signed.

## Install or update from the sources

```sh
cargo build --release
sudo packaging/install.sh
```

This starts three services, now and with the machine:

| Service | Runs as | Does |
| --- | --- | --- |
| `tw-core` | `tracewarden`, without any right | detects, keeps the journal, answers `tracewarden` |
| `tw-sensor` | root, with the rights to read files and to see which program a process runs | reads the logins in journald and the logs of web servers, watches the files that matter, who opens your passwords, your webcam or your keyboard, which programs start or go to other machines, and who waits on a port |
| `tw-act` | root, with the rights to pause a program, to see its connections and to close them | says which ransomware or thief of passwords it would have paused, or pauses it if you asked for it; cuts the network when you ask |

### For your own user

```sh
sudo usermod -aG tracewarden "$USER"                    # log out and in again
tracewarden status
systemctl --user enable --now tracewarden-notify         # desktop notifications
```

Notifications need `notify-send`: `libnotify` on Fedora, `libnotify-bin` on Debian and Ubuntu. They are in English or in French, as the desktop.
With the application installed, a click on one opens it on that alert.

**Membership of the group is a right**: its members see the alerts, with the names and addresses in them, and can cut the network of this machine.

## The application

A window shows what `tracewarden` tells in the terminal: whether the PC is watched, what is to look at, what each alert means and what to
do. A server does without it.

![The home screen: three things to look at, the last 24 hours, and what the machine does now](images/app-home.png)

It needs [Node.js](https://nodejs.org) 22 or later to build, and WebKitGTK, the web engine of GNOME, to run:

```sh
sudo dnf install nodejs webkit2gtk4.1-devel              # Debian, Ubuntu: nodejs npm libwebkit2gtk-4.1-dev
npm --prefix app ci
npm --prefix app run app                                 # a few minutes the first time
sudo packaging/install.sh
```

Then open **Tracewarden** among your applications, or type `tracewarden-app`. It is in English, or in French when your session is. It
runs as you, opens no port and changes nothing: what only root sees, it says so, with the command that shows it.

A blank window is a known trouble between WebKitGTK and some NVIDIA drivers. Try `WEBKIT_DISABLE_DMABUF_RENDERER=1 tracewarden-app`.

## Try it

`tracewarden learn ssh-bruteforce` and `tracewarden learn local-password-guessing` say how to set off
each alert on your own machine. The shortest: `sudo -k; sudo true` with three wrong passwords, three times.

Four commands need no service:

- `sudo tracewarden audit` checks how well the machine is set up;
- `sudo tracewarden ports` lists the open ports with their programs;
- `sudo tracewarden hunt` looks for signs that someone is already inside: run it once now, and look at the list of what starts by itself. It takes from a second to a few minutes, and changes nothing. On Windows, `tracewarden hunt` in a terminal of an administrator.
- `sudo tracewarden verify` finds the files that are not what their packages installed. It takes a minute or more.

## A PC, a server or a lab

The same alert is not as serious everywhere. Tracewarden takes this machine for a PC. If it is something else:

```sh
tracewarden profile server                               # what it would change, and why
sudo tracewarden profile server --set                    # or lab
sudo systemctl restart tw-core
```

No protection is turned off: what counts less is still written and shown, without a notification. To choose for one alert, in `/etc/tracewarden/config.toml`:

```toml
[severity]
TW-NET-019 = "info"                                      # info, low, medium, high or critical
```

On Windows, in a terminal of an administrator, without `sudo`, then `Restart-Service TracewardenCore`.

## Bans, simulated

`tracewarden bans` shows the addresses Tracewarden would have blocked, and the logins that would have been locked out.
**Nothing is blocked in this version.** Let it run for two weeks, and see `tracewarden learn bans`. To leave out an address of
yours, in `/etc/tracewarden/config.toml`:

```toml
[bans]
allow = ["203.0.113.10"]
```

## USB devices

`tracewarden devices` lists what is plugged into USB and what each device can do. What is there at the first start is taken as
known; anything new after that is an alert, once. If a USB stick shows as a keyboard, unplug it, then read
`tracewarden learn usb-devices`.

## Passwords and keys

An alert says when a program that is not your browser opens its passwords or cookies, when something reads your SSH keys, a wallet of
cryptocurrency, or what keeps you logged in to Discord, Telegram, Steam, Signal or Slack. For a browser of your own, a portable program, or a backup, in `/etc/tracewarden/config.toml`:

```toml
[secrets]
allow = ["/home/alice/firefox"]
```

Never put `python`, `node`, `bash` or `cat` there. See `tracewarden learn stolen-secrets` and `tracewarden learn wallets-sessions`.

The tokens of npm, GitHub, AWS, Docker or Kubernetes, and the login of a coding assistant, have a list of their own, for tools that live in your home or run in Python:

```toml
[tokens]
allow = ["/home/alice/.nvm"]
```

See `tracewarden learn developer-tokens`.

## Projects of others

An editor or a coding assistant can run commands of a project as soon as you open it. This says which, and runs nothing:

```sh
tracewarden projects FOLDER   # before you open a project that comes from elsewhere
tracewarden projects          # all those of your home
```

Without `sudo`: it reads what you can read. See `tracewarden learn booby-trapped-projects`.

## Decoys

Thieves also search for passwords in ordinary files. False ones tell when someone does. In your own session, without `sudo`:

```sh
tracewarden decoys put       # three files in your documents and downloads, that open nothing
tracewarden decoys           # where they are
tracewarden decoys remove    # to take them away
```

Do not write in them. An alert comes when a program opens one, even if it is you: this is how to try. See `tracewarden learn decoys`.

## An alert about something of yours

A script for your shortcuts, a backup, an AppImage: under the alert, in the application, click on **It is normal**. The desktop asks for the password of an administrator, each time. In a terminal:

```sh
sudo tracewarden approve 1234            # the number of the alert, as `tracewarden watch` shows it
tracewarden approve                      # what was approved
sudo tracewarden approve --remove ID     # to take one back
```

**One program, or one script, for one thing.** A script that may listen to the keyboard may not read passwords, and Python itself is allowed nothing. The alert comes back when the file changes. A program that only an administrator can change stays approved when it is updated.

Some things cannot be approved this way, because a thief would use them too: `curl`, `cat`, Python without a script, a script that wants passwords. The lists in this page can, if you are sure. See [ADR 0049](adr/0049-saying-that-something-is-normal.md).

On Windows, in a terminal of an administrator, without `sudo`.

## Ransomware

An alert says when photos, documents or text files turn to noise, five in a minute. It comes too late for those five:
`tracewarden learn ransomware` says what to do, and is worth reading before it happens.

Tracewarden can also pause the program, and with it the damage. **At first it only says what it would have paused.** It counts the days without a mistake, and after fourteen the application proposes to stop them for real. You can choose before:

```sh
tracewarden stopping                    # how the simulation goes
sudo tracewarden stopping on            # ransomware and thieves of passwords are stopped, from now on
sudo tracewarden stopping simulate      # back to being told
```

If a program of yours is named, say that it is normal rather than wait: `sudo tracewarden approve NUMBER`. `mode` under `[ransomware]` in the configuration comes first, for whoever writes it there. See [ADR 0066](adr/0066-stopping-for-real.md).

For a backup that encrypts file by file:

```toml
[encryption]
allow = ["/usr/bin/gpg"]
```

## Thieves of passwords

An alert says when a program reads the passwords of your browser and goes to the Internet. Tracewarden can also stop it on the way. As above, it only says what it would have done at first, and `sudo tracewarden stopping on theft` stops it for real.

- **On Linux**, the program is paused when it goes out, and its connections are closed. If it was you: `tracewarden resume NUMBER`, or a button of the application.
- **On Windows**, which cannot pause, it is ended as soon as it reads, **and what it had not saved is lost**. Its program is then kept out of the network: `tracewarden resume PATH` as an administrator, or the same button. A script is kept out
  with what runs it: all of Python, for example.

A tool of yours that reads them, to save your profile for example, goes in the list first: `tracewarden learn stolen-secrets`.

## Someone else uses your PC

AnyDesk, TeamViewer, RustDesk and more than 50 others let someone elsewhere see and use this machine. False technical supports have people install them. **Tracewarden stops them as soon as they start**, until you say that it is you: a button of the application, or

```sh
sudo tracewarden approve --tool AnyDesk
```

On Windows, in a terminal of an administrator, without `sudo`. A tool that was there before Tracewarden is only told once: nothing changes for it.

For a machine that you reach this way yourself, before you install the tool:

```toml
[control]
allow = ["RustDesk"]       # or mode = "simulate", to be told and nothing more
```

SSH and Remote Desktop are not concerned. See `tracewarden learn remote-control`.

## What happened around an alert

The application shows it under each alert that is about a program: where it was opened from, what started it, and what each of them did, in order. In a terminal, with the number that `tracewarden watch` shows:

```sh
tracewarden story 812
```

It is kept for the last 100 alerts.

## Stopping the program of an alert

**Stop this program**, under an alert in the application, or with the number that `tracewarden watch` shows:

```sh
tracewarden stop 812
```

It stops with all that it started. On Linux it is paused: `tracewarden resume`, with the number that the command gives, lets it go on where it was, and `tracewarden stop 812 --end` ends it. On Windows it is ended, and may not go to the network any more
unless other programs count on it: the application lets it in again.

No password is asked for your own programs. For those of root or of someone else, on Linux, the application asks for the one of an administrator, and the command needs `sudo`. The desktop, what your session lives by and the services of the system are left alone.
See `tracewarden learn stopped-programs`.

## Setting aside what starts it again

**Look for what would start it again**, under an alert in the application, or:

```sh
tracewarden clean 812          # looks, and changes nothing
tracewarden clean 812 --all    # sets aside what it found and what is yours
sudo tracewarden clean 812 --all   # the same for what is of the system
```

Nothing is deleted. `tracewarden clean` lists what was set aside, and `tracewarden clean --back` puts one back where it was, as **Put it back** does in *My PC now*. The programs themselves are shown, and left there unless you choose them.

## Comparing your packages with the list of malicious ones

```sh
tracewarden packages --update   # downloads the list of today, about 2 MB, then compares
tracewarden packages            # compares, and opens no connection
tracewarden packages --daily on # downloads it each day while your session is open, and tells you if one that you have was added to it
```

Nothing else in Tracewarden opens a connection, and nothing is downloaded unless you ask. With `--daily on`, what shows the notifications does it; `--daily off` stops it. Once a list is there, each package is also compared with it as it is installed (TW-SUP-001). The list comes from the page of this project on GitHub, that makes it each night from the public data of [OSV](https://osv.dev). **Nothing about your machine is sent**: the comparison is made on it. The application has the same in *My PC now*.
See `tracewarden learn malicious-packages`.

## Cutting the network

Someone moves your mouse, or an alert is critical: one click in the application, or

```sh
tracewarden internet off
```

Nothing leaves this machine any more and nothing comes in, local network included, and no password is asked. To have it back, a restart, or

```sh
sudo tracewarden internet on
```

On Fedora it needs `nftables`, which is there already. On Windows, the firewall of Windows has to be on: with another antivirus that has its own, the button may say that it cannot. See `tracewarden learn network-cut`.

## Webcam, microphone, screen and keyboard

`tracewarden capture` shows which programs use the webcam and the microphone now, and which record the screen on Linux. Run it in your own session, without sudo.

An alert says when a program that is not made for it opens one, or records the screen. Most programs go through PipeWire: for them, the alert comes from
the desktop notifications above and needs `pw-dump`, in `pipewire-utils` on Fedora and `pipewire-bin` on Debian and Ubuntu.

For a program of your own, there is a list as above, under `[capture]`: see `tracewarden learn webcam-microphone`.

Another alert says when a program listens to the keyboard. For a tool of yours that changes what keys do, the list is under `[input]`: see
`tracewarden learn keyboard-screen-clipboard`.

## Suspicious programs

An alert says when a program becomes root without the right to, gives a shell to another machine, runs from memory or from a temporary
folder. For a tool of yours that does the last two, such as `cargo test`:

```toml
[programs]
allow = ["/home/alice/.rustup"]
```

See `tracewarden learn suspicious-programs`.

## Miners of cryptocurrency

An alert says when a program mines, or when one in a cache or a temporary folder keeps the processor busy for ten minutes. If you mine yourself:

```toml
[mining]
allow = ["/home/alice/miners"]
```

See `tracewarden learn mining`.

## Commands that pages have you paste

An alert says when a command hides what it runs, as false pages have people paste to "prove that they are human", or when a script is fetched and run at once from a place that is not well known.
Nothing has to be set. On Windows, what is typed in PowerShell is looked at for this, and forgotten at once unless it is such a command: `--no-typed` in the command of the service turns it off. See `tracewarden learn pasted-commands`.

## Certificates, proxies and DNS

An alert says when something new stands between this machine and the sites that you visit. What was there before is shown by `tracewarden hunt`. An antivirus, AdGuard or mkcert raises one when it is installed: it is true, and it is up to you. See `tracewarden learn diverted-web`.

## Programs that go to the Internet

An alert says when a shell is connected to another machine, or when a program goes to the Internet for the first time from a place where none should be: a cache, the settings, a temporary
folder. On Windows, it comes up to half a minute later. A tool of yours that makes a new folder there each time goes in `[programs] allow`, as above. See `tracewarden learn outgoing-connections`.

What your browser visits is not kept: the journal has one address an hour for each program, at most.

## Open ports

An alert says when a program lets others connect to this machine for the first time. `sudo tracewarden ports` lists them all. Fedora
Workstation lets everything above port 1024 through its firewall: `tracewarden learn open-ports` says how to close it.

## Web servers

The access logs of nginx and Apache are read where Fedora, Debian and Ubuntu put them, in their usual format. For a
log elsewhere:

```sh
sudo systemctl edit tw-sensor
```

```ini
[Service]
ExecStart=
ExecStart=/usr/libexec/tracewarden/tw-sensor --web-log /srv/site/access.log
```

`tracewarden status` says how many requests were read, and how many lines were not of a known format.

**Behind a proxy**, every request seems to come from it. Tell the web server whom to believe, with `set_real_ip_from`
and `real_ip_header` in nginx, or `mod_remoteip` in Apache.

## Where things are

| Path | What |
| --- | --- |
| `/etc/tracewarden/rules/` | the detection rules; `tw-core` refuses those that others than root can write |
| `/etc/tracewarden/rules.old/` | rules you had changed, before an update replaced them |
| `/etc/tracewarden/config.toml` | the configuration, if you need one: the defaults work without it |
| `/var/lib/tracewarden/journal/` | the journal, where changes show |
| `/var/lib/tracewarden/bans.json` | the bans of the last 30 days |
| `/var/lib/tracewarden/history.json` | the last alerts and the activity of two days, for the application. The journal has everything |
| `/var/lib/tracewarden/devices.json` | the USB devices seen on this machine. Without it, those plugged in at the next start are taken as known |
| `/var/lib/tracewarden/extensions.json` | the extensions of the browsers seen on this machine |
| `/var/lib/tracewarden/skills.json` | the skills of assistants that look like traps, and were told |
| `/var/lib/tracewarden-sensor/` | how far the sensor read, and what it knew: the ports, the programs with more rights, the firewall that was on |

After a change to the rules or the configuration: `sudo systemctl restart tw-core`.

## If something is wrong

```sh
tracewarden status
systemctl status tw-core tw-sensor
journalctl -u tw-core -u tw-sensor -u tw-act -n 50
```

## Remove

```sh
sudo packaging/install.sh --remove
```

The configuration, the rules, the journal and the user `tracewarden` are kept, so nothing is lost by
mistake. To remove them too:

```sh
sudo rm -r /etc/tracewarden /var/lib/tracewarden /var/lib/tracewarden-sensor
sudo userdel tracewarden
```
