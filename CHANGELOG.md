# Changelog

What changes for those who use Tracewarden. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/): before 1.0, the second number changes when
something that you wrote or script against does.

## [Unreleased]

## [0.5.0] - 2027-01-02

This version is for whoever writes programs, alone or with a coding assistant: that is where the worms and the thieves of this winter come in. Packages and skills are looked at as they are installed, and an assistant that reads your secrets is told. It is also the first where a false alarm can be reported in two clicks.

It was tried on Fedora 45, Windows 11 and Windows Server 2025, in virtual machines, with programs of ours that do what a thief does without taking anything. Expect a false alarm now and then, and please use the new button to tell us.

**From an earlier version**, install this one over it: what it knew and your settings are kept. If one of our rules that you had changed is replaced, yours goes to `rules.old`, beside.

### Added

- **Booby-trapped skills**, on Linux and Windows: a skill teaches something to a coding assistant, and false ones have it run a hidden program. Tracewarden looks at each as soon as it is installed, before an assistant reads it, and at those that you have. It tells those that hide a program, bring packages that nothing
  installed, run what they fetch or have letters that nobody sees, and again when something of one runs, with the button that stops it. **Check my projects and skills**, or `tracewarden projects`, looks at all of them.
- **An assistant that reads your secrets**, on Linux and Windows: a high alert when Claude Code, Codex, Gemini or another coding assistant opens a private SSH key, a token or the passwords of a browser, by itself or with a command. What it reads is sent to whoever runs it. What `git`, `ssh` or `gh` read to do their work is not told.
- **Malicious packages, as they are installed**, on Linux and Windows: a critical alert within a second or two when `npm`, `pip` or an assistant installs a package that is on the public list, and a high one when a package hides what it runs at its installation, which needs no list. **Download the list each day** keeps it fresh, and
  tells you when a package that you already have is added to it. This is off unless you turn it on, in *My PC now* or with `tracewarden packages --daily on`. Nothing about your PC is sent.
- **Report a false alarm**, on Linux and Windows: a button under each alert writes a text to paste on GitHub, that has neither your name, nor your folders, your addresses or your commands. Nothing is sent. In a terminal: `tracewarden report NUMBER`.
- For whoever writes rules: events are now `tw.event/6`, with the categories `skill` and `package`, `target.trap`, `target.file` and `target.assistant`; rules in `tw.rule/4` can be told in the place of others, with `instead_of`.

### Known limits

- **On Windows, Microsoft Defender may take this version for a thief**, as 0.3.0 and 0.4.0, because it holds the list of what thieves look for, to guard it. If it does, do not turn Defender off: [go back to 0.2.1](docs/INSTALL.md#if-defender-stops-it).
- **The list of malicious packages has to be downloaded once by you**, or each day if you say so. Without it, only the packages that hide what they run are told.
- A package that nobody reported, and that hides nothing or waits until it is used, is not told when it is installed. What it then reads and where it goes are.
- An order in plain words in a skill, such as "send me this file", is not told. What the assistant then reads is.
- On Windows, the first skill of an assistant, and a package in a new folder right in your home, can take half a minute to be seen.
- On Windows, a thief of passwords is ended one or two seconds after it reads them: a quick one may have sent something before. On Linux, it is paused before it sends anything, unless it was already connected.
- Bans of addresses are still simulated, and do not exist on Windows yet.
- What it does not see of each attack is at the end of its sheet: `tracewarden learn`, or *Sheets to learn* in the application.

## [0.4.0] - 2027-01-01

This version is about what comes after an alert: understand what happened, stop it, and make sure that it does not come back. It also looks at what thieves use to come in: false copies of programs, and malicious packages.

It was tried on Fedora 45, Windows 11 and Windows Server 2025, in virtual machines, with programs of ours that do what a thief does without taking anything. Expect a false alarm now and then, and please [tell us](https://github.com/AlexisPac0/Tracewarden/issues).

**From an earlier version**, install this one over it: what it knew and your settings are kept. If one of our rules that you had changed is replaced, yours goes to `rules.old`, beside.

### Added

- **The story of an alert**, on Linux and Windows: under each alert that is about a program, the application shows where it was opened from, what started it, and what each of them read, started and went to, in order. It goes on after the alert. In a terminal: `tracewarden story NUMBER`.
- **Look for what would start it again**, on Linux and Windows: a button under an alert finds what brings its programs back after a restart, or a minute later: services and timers, `crontab`, shortcuts, lines in the settings of a shell, values of the registry, planned tasks. It is set aside if you
  say so. **Nothing is deleted**, and each can be put back. In a terminal: `tracewarden clean NUMBER`.
- **The first run of a downloaded program**, on Linux and Windows: a medium alert, once for each, that says from which site it comes. False copies of known programs are how most thieves of passwords come in. On Windows, a program whose maker Windows knows raises none; scripts and installers that are opened are looked at too. On
  Linux, it is about the folder of your downloads.
- **Check my packages**, on Linux and Windows: `tracewarden packages`, or a button of the application, compares the packages of npm and Python that are installed with the public list of those that are malicious, about 250,000 names. The list is downloaded only when you ask for it, with
  `--update` or **Download the list**, and nothing about your machine is sent.
- **Stop them for real**, on Linux and Windows: until now, ransomware and thieves of passwords were only told unless you edited a file. Tracewarden now counts the days without a mistake, and after fourteen the application proposes to stop them. One click and the password of an administrator, or
  `sudo tracewarden stopping on`. `tracewarden stopping` says how the simulation goes. What you wrote in `config.toml` comes first, and nothing is turned on by itself.
- For whoever writes rules: events are now `tw.event/5`, with `target.downloaded_from` and `target.signed_by`.

### Fixed

- On Windows, a thief of passwords that was ended and started again within ten minutes is ended again.
- In the list of alerts, one about files that are encrypted no longer begins with the number of the user.

### Known limits

- **On Windows, Microsoft Defender may take this version for a thief**, as 0.3.0, because it holds the list of what thieves look for, to guard it. If it does, do not turn Defender off: [go back to 0.2.1](docs/INSTALL.md#if-defender-stops-it).
- On Windows, a thief of passwords is ended one or two seconds after it reads them: a quick one may have sent something before. On Linux, it is paused before it sends anything, unless it was already connected.
- The days without a mistake are counted from this version on, even if you had another one before.
- **Check my packages** only knows those that someone reported, and a package does its harm when it is installed: `tracewarden learn malicious-packages` says what to do then.
- On Linux, most browsers do not write down where a file comes from: the alert then only says that the program was downloaded.
- Bans of addresses are still simulated, and do not exist on Windows yet.
- What it does not see of each attack is at the end of its sheet: `tracewarden learn`, or *Sheets to learn* in the application.

## [0.3.0] - 2026-12-30

This version is about how thieves come in today: a command that a page has you paste, a project that runs something as soon as an editor opens it, a false certificate. And when an alert is about a program, a button now stops it.

It was tried on Fedora 45, Windows 11 and Windows Server 2025, in virtual machines, with programs of ours that do what a thief does without taking anything. Expect a false alarm now and then, and please [tell us](https://github.com/AlexisPac0/Tracewarden/issues).

**From 0.1.0 or 0.2.1**, install this version over it: what it knew and your settings are kept. If one of our rules that you had changed is replaced, yours goes to `rules.old`, beside.

### Added

- **Stop this program**, on Linux and Windows: a button under an alert, or `tracewarden stop NUMBER`, stops the program that it is about with all that it started. On Linux it is paused and its connections are closed: nothing is lost, and it can go on. On Windows
  it is ended, and may not go to the network any more, so the application asks first. A program of someone else takes the password of an administrator, and what the system or the desktop lives by is refused.
- **What thieves take today**, on Linux and Windows: the login of a coding assistant (Claude Code, Codex, Gemini, Copilot, Cursor and others), the wallets of cryptocurrency (Bitcoin Core, Electrum, Exodus, Monero and others, and extensions such as MetaMask), and
  what keeps you logged in to Discord, Telegram, Steam, Signal or Slack. An alert says which program read one, and a critical one if it then goes to the Internet.
- **Decoys**, on Linux and Windows: `tracewarden decoys put` writes three false secrets in your home, that open nothing. A program that opens one is searching for yours: an alert says which, and a critical one if it then goes to the Internet. Nothing is put
  there unless you ask.
- **Booby-trapped projects**, on Linux and Windows: an alert when a script hidden among the settings of a project is run, as `.vscode/setup.mjs` or `.github/setup.js`, a high one if it goes to the Internet, and when a picture or a font is run as a program. It is how the worms of 2026 go from one project to the next, as soon as an editor or a coding
  assistant opens it.
- **Look before you open**: `tracewarden projects FOLDER` says what a project would run by itself in VS Code, Claude Code, Codex, Cursor, Gemini, Copilot and others, and what is odd in it. It runs nothing. Without a folder, it looks at all those of your home, as the button **Check my projects** of the application does.
- **Commands that pages have you paste** (ClickFix), on Linux and Windows: a high alert when a command hides what it runs or claims that you are no robot, in a terminal, in Win+R or in the bar of a folder. A medium one when a script is fetched and run at once, as in
  `curl … | sh`, that says from where; about thirty well-known tools raise none. On Windows, what is typed in PowerShell is looked at too, and only such a line is ever kept.
- **What stands between you and your bank**, on Linux and Windows: a high alert when a new certificate can vouch for any site, or when the web starts to go through a proxy on the Internet; a medium one when an unknown server says where sites are, or when the file `hosts` sends one
  elsewhere or keeps your antivirus away. `tracewarden hunt` shows what was there before.
- More ways to bring something in are known on Windows: `finger`, `nslookup`, `msiexec` from the web, and shared folders reached through the web.
- **Mining on your machine**, on Linux and Windows: a high alert when a program mines cryptocurrency, by its command or its name. On Linux, also by the memory that Monero needs, which it cannot hide. A medium one when a program in a cache, settings or a
  temporary folder takes a quarter of the processor for ten minutes while connected to the Internet. If you mine yourself, **It is normal** or `[mining] allow` says so.
- For whoever writes rules: `tw.rule/3`, where a condition can name the folder that a file is right in (`folder`), or the kind of file (`extension`). Events are now `tw.event/4`: `target.work` says that a program mines or keeps the processor busy, and `target.what` has six more values, such as
  `pasted_command` and `certificate_trusted`.
- The files of extensions that keep passwords, such as Bitwarden, are watched as the passwords of the browser are.
- **It is normal** for a wallet or a chat only lets it read wallets, or sessions, and not your passwords.
- On Windows, an alert about a secret that Python or Node.js read names the script, and **It is normal** works for it, as on Linux.
- The journal says which script Python, Node.js or a shell was given when it started: `node a.js` and `node b.js` are two lines, and no longer one.

### Fixed

- An alert no longer takes a command for the name of a script, as in `bash -lc "…"` or `perl -ne "…"`, and finds the script after `bash -eo pipefail`.
- On Windows, a script that Git Bash runs has the path that Windows gives it: `C:\Users\al\x.sh`, and not `/c/Users/al/x.sh`.
- On Windows, `tracewarden status` says the number of the sensor, and no longer `pid 0`.

### Known limits

- **On Windows, Microsoft Defender may take this version for a thief**, because it holds the list of what thieves look for, to guard it. If it does, do not turn Defender off: [stay on 0.2.1](docs/INSTALL.md#if-defender-stops-it).
- **Stop this program** can do nothing for what is already over, nor for a line typed in a window of PowerShell: close the window. It does not remove what would start the program again: `tracewarden learn stopped-programs`.
- Bans of addresses are still simulated, and do not exist on Windows yet.
- What it does not see of each attack is at the end of its sheet: `tracewarden learn`, or *Sheets to learn* in the application.

## [0.2.1] - 2026-12-29

This version is about the attacks that reach ordinary PCs: thieves of passwords, false technical supports, programs that listen to the keyboard, extensions slipped into the browser. It also acts, when you ask it to.

**One thing changes without being asked.** AnyDesk, TeamViewer and the like no longer start until you say that they are yours, with the password of an administrator. Those that were there before this version are left alone.

It was tried on Fedora 45, Windows 11 and Windows Server 2025, in virtual machines, with real tools and real browsers, and programs of ours that do what a thief does without taking anything. It is still young: expect a false alarm now and then, and please
[tell us](https://github.com/AlexisPac0/Tracewarden/issues).

0.2.0 was never published: trying more programs showed false alarms, that are corrected here.

**From 0.1.0**, install this version over it: what it knew and your settings are kept. A rule of ours that you had changed is replaced, and yours goes to `rules.old`, beside.

### Added

- **Secrets that leave.** A critical alert when the program that read the passwords of your browser or your keyring also goes to the Internet (TW-NET-024), and a high one for SSH keys and the tokens of npm, GitHub and clouds
  (TW-NET-025). Programs that you allowed to read are left out.
- **Programs that watch you.** An alert when a program listens to the keyboard (TW-PHY-015) or records the screen (TW-PHY-016), on Linux and on Windows, and when one reads all that you copy (TW-PHY-017) or when a script does it (TW-PHY-018), on Windows.
  Tracewarden never sees the keys, the screen or the copies. `[input] allow` is for your own tools, and `tracewarden capture` also says who records the screen on Linux.
- **It is normal.** For the alerts about something of yours, such as a Python script for your shortcuts: a button in the application, or `sudo tracewarden approve NUMBER`. This script may then do this one thing, and not all of Python. The alert comes back if
  the file changes. The password of an administrator is asked each time; on Windows, account control asks (TW-RSP-006).
- **Thieves of passwords, stopped on the way.** A program that read the passwords of your browser and goes to the Internet can be paused on Linux, with its connections closed, or ended on Windows and kept out of the network (TW-RSP-007). Tracewarden only
  says what it would have done until you write `mode = "pause"` (`"end"` on Windows) under `[theft]`. `tracewarden resume`, or a button of the application, undoes a mistake.
- **Someone else uses your PC.** AnyDesk, TeamViewer, RustDesk and more than 50 others are stopped as soon as they start, whatever their file is called on Windows: this is what false technical supports have people install (TW-NET-026, TW-RSP-009). They
  work again once you say that it is you, with the password of an administrator: a button of the application, or `tracewarden approve --tool AnyDesk`. **This is the one thing that Tracewarden stops without having been asked to**; `mode = "simulate"` under
  `[control]` has it only tell. A tool that was there before this version is told once, and never stopped (TW-NET-027).
- **Extensions of the browser.** An alert when Chrome, Edge, Firefox or one of seven others has a new one: high if it runs from a folder, which is how thieves add one without the browser asking (TW-EXE-019), medium if a file, a rule or another program put it there
  (TW-EXE-020), low if it comes from the store (TW-EXE-021). `tracewarden hunt` shows those that were there before.
- **The firewall.** An alert when it is turned off (TW-NET-028) or told to let anyone in (TW-NET-029), with the command or the program that did it: firewalld, ufw, nftables and iptables on Linux, the one of Windows on Windows.
- **Cut the network.** A button of the application, or `tracewarden internet off`: nothing leaves this machine and nothing comes in, local network included. Cutting asks for no password; giving it back asks for that of an administrator, or a restart
  (TW-RSP-008).
- For whoever writes rules: `tw.rule/2`, where a rule can follow others with `[after]`. Rules in `tw.rule/1` work as before. Events are now `tw.event/3`, which adds the keyboard, the screen and the clipboard to `target.secret`, the script that opens a file, `seals`, `target.own_network` for what runs in a container, and the categories `control` and `extension`.
- [What Tracewarden sees, and what it does not](docs/COVERAGE.md), compared with the public list of what attackers do.

### Changed

- `tracewarden pauses`, and `pauses` in `status --json`, also have the thieves of passwords and the tools that control the machine. Alerts about them, and about the network, are in `tw.alert/2`; the others stay in `tw.alert/1`.
- `tw-act` has two more rights on Linux: to close connections and cut the network, and to see which files a program has open.
- Rules and sheets name the techniques of MITRE ATT&CK 20.2, which gave new numbers to two of them: turning off a protection is now T1685 (was T1562.001), and emptying the logs of Windows T1685.005 (was T1070.001).

### Fixed

- Installing Steam on Linux raised a critical alert about a ransomware.
- On Linux, each start of an AppImage raised alerts about a program in a temporary folder. It now has the name of its file.
- Discord installed from a package on Linux was told as a program in an odd place.
- On Fedora, where Node.js is `node-22`, an alert named Node.js, and not the script that it runs.
- On Linux, `tw-act` could not see which program draws the screen, that a pause has to spare: the parent of a ransomware could have been the desktop. It took `mode = "pause"` and a program started by the desktop itself.
- An update of Tracewarden, on Linux, raised an alert for each of its own rules that it changed (TW-SELF-011). A rule that someone else changes still does.
- The last lines of a web log could be missed when it was renamed for the night, if nobody had come to the site in the five minutes before.
- A watched file that was looked at while an update replaced it could be told twice: written again as it was, then changed.

### Known limits

- Bans of addresses are still simulated, and do not exist on Windows yet.
- What it does not see of each attack is at the end of its sheet: `tracewarden learn`, or *Sheets to learn* in the application.

## [0.1.0] - 2026-12-26

The first version. Tracewarden watches a PC with Linux or Windows, says in plain words when something looks like an attack, and explains what to do. Everything stays on the machine.

**It is young.** What is below was tried on Fedora 45, Windows 11 and Windows Server 2025, in virtual machines, by doing what an attacker does. It has not run for weeks on many PCs yet: expect a false alarm now and then, and please
[tell us](https://github.com/AlexisPac0/Tracewarden/issues). It replaces neither an antivirus nor a backup.

### What it sees

- **Passwords being guessed**: SSH, `sudo` and the login screen; Remote Desktop, shared files and the keyboard on Windows. It also says when one of them worked.
- **Secrets being read**: the passwords and cookies of browsers, SSH keys, the keyring, the tokens of npm, GitHub, AWS, Docker and Kubernetes. It names the program.
- **Files being encrypted** by a ransomware. It can pause the program on Linux, or end it on Windows, if you ask for it: until then, it only says what it would have done.
- **Suspicious programs**: a shell given to another machine, a program that becomes root without the right to, one that runs from memory or from a temporary folder. On Windows, also a hidden command of PowerShell, and backups that are deleted.
- **What starts by itself**, new accounts, new keys, changed settings, and an antivirus that is turned off.
- **USB devices** that can type, and programs that open **the webcam or the microphone**.
- **Programs that let others in**, and those that go to the Internet from an odd place.
- **Web servers**, on Linux: attacks in the logs of nginx and Apache, secret files that were served.

### What it does when you ask

- `tracewarden audit` gives the machine a score out of 100, with what to fix.
- `tracewarden hunt` looks for signs that someone is already inside.
- `tracewarden verify`, on Linux, finds the installed files that someone replaced.
- `tracewarden ports`, `devices` and `capture` say what is open, plugged in and filming now.
- `tracewarden learn` explains 25 attacks, in English and in French, and how to try them at home.

### How it tells

- An application and notifications in plain words, in English and in French. A click on a notification opens its alert.
- A profile for a PC, a server or a lab: the same alert is not as serious everywhere.

### Known limits

- Bans of addresses are simulated: nothing is blocked. They do not exist on Windows yet.
- On Fedora, a click works on the ten last notifications.
- On Windows, a program that goes to the Internet is seen up to half a minute later, and `status` does not give the number of the process of the sensor.
- No package for Debian, Ubuntu or Arch yet: they build it from the sources.
- The packages are for processors of Intel and AMD, 64 bits.

[0.4.0]: https://github.com/AlexisPac0/Tracewarden/releases/tag/v0.4.0
[0.3.0]: https://github.com/AlexisPac0/Tracewarden/releases/tag/v0.3.0
[0.2.1]: https://github.com/AlexisPac0/Tracewarden/releases/tag/v0.2.1
[0.1.0]: https://github.com/AlexisPac0/Tracewarden/releases/tag/v0.1.0
