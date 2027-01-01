# Features

The full catalogue lists about 200 features. Each one has a stable ID of the form
`TW-<DOMAIN>-<number>` that never changes, even if the idea is dropped: issues, branches,
commits and rules reference it.

## How to read an entry

| Field | Values |
| --- | --- |
| Mode | Real time (daemon), Audit (on demand), Both, Configuration |
| Difficulty | Easy, Medium, Hard, Research (uncertain outcome, we try and document what we learn) |
| Phase | P0 to P5, PW for Windows, see the roadmap in the README |

## Domains

An attacker gets in, acts, then hides. Ten domains watch a specific layer; the others work across all of them.

| Layer | Domain | Code | Examples |
| --- | --- | --- | --- |
| Get in | Network and exposed services | NET, SVC | Port scans, beaconing, DNS tunnels, web attacks in server logs |
| Get in | Physical and hardware | PHY | USB inventory and allowlist, keystroke injection, webcam and microphone use |
| Get in | Identities and sessions | IDN | Brute force, success after failures, new admin, SSH key added, PAM backdoor |
| Get in | Software supply chain | SUP | Vulnerable packages, `curl \| bash` installs, install scripts, update behaviour diff |
| Act | Processes and privileges | EXE | Generic privilege escalation, reverse shells, fileless execution, persistence |
| Act | Files, data and secrets | FIL | File integrity, processes reading browser cookies or SSH keys, ransomware |
| Hide | Kernel | KRN | Kernel modules, loaded eBPF programs, hidden hooks, cross-view comparison |
| Hide | Boot and firmware | BOOT | Secure Boot state, `/boot` integrity, TPM measured boot, UEFI analysis |
| Hide | Containers and virtualisation | VIRT | Container escapes, Proxmox audit, hypervisor-level monitoring |
| Everywhere | Decoys | DEC | SSH tarpit, canary tokens, honeypots, single packet authorization |
| Everywhere | Response | RSP | Bans, dry-run, quarantine, VM snapshot, evidence collection |
| Everywhere | Audit and posture | AUD | Score out of 100, SELinux, disk encryption, "am I already compromised?" |
| Everywhere | Threat intelligence | INT | Public blocklists, offline GeoIP, indicators of compromise |
| Everywhere | Detection engine | ENG | TOML rules, Sigma import, correlation, provenance graph, baselines |
| Everywhere | Self-protection | SELF | Privilege separation, hash-chained journal, signed rules, anti-blinding |
| Everywhere | Learning and lab | LRN | Learning sheets, training mode, measured ATT&CK coverage |
| Everywhere | Interfaces | UI | CLI, terminal UI, web dashboard, notifications |
| Everywhere | Profiles and sharing | PRF | Built-in profiles, safe import, architecture plans, community hub |
| Everywhere | Tools of artificial intelligence | AI | Their keys, booby-trapped projects, what an assistant does on its own |
| Platform | Windows | WIN | Event log, RDP brute force, ETW sensor, LSASS access, Windows Firewall bans |

## Flagship features

| ID | Feature | Why it matters |
| --- | --- | --- |
| TW-ENG-007 | Provenance graph | An alert arrives with the full story of the attack: [ADR 0062](adr/0062-the-story-of-an-alert.md) |
| TW-EXE-002 | Generic privilege escalation | Catches unknown kernel exploits by their effect |
| TW-VIRT-006 | Hypervisor-level monitoring | Sees what a rootkit inside a VM hides |
| TW-LRN-001 to 008 | Learning mode | Explains every alert, measures real coverage |

## Added with the code

Entries the code needed before the detailed tables were imported.

| ID | Feature | Phase | Why it matters |
| --- | --- | --- | --- |
| TW-IDN-001 | SSH brute force | P1 | Many wrong passwords from one address, on one account or many |
| TW-IDN-002 | Success after failures | P1 | A password that works after many that did not: critical when the account is one of those tried |
| TW-IDN-003 | Accounts changed | P1 | A second root, a new account or a changed password, in `/etc/passwd`, `shadow` or `group` |
| TW-IDN-004 | SSH key added | P1 | A key in `authorized_keys` opens an account for good, whatever its password becomes |
| TW-IDN-005 | Accounts of services | P1 | One that has a password is an account that nobody looks at. `tracewarden audit` and `tracewarden hunt` |
| TW-IDN-009 | Login checks changed | P1 | One line of PAM can accept any password, or keep a copy of each |
| TW-IDN-012 | Local password guessing | P1 | Failures of `sudo`, `su` and console logins: someone already inside wants more rights |
| TW-IDN-013 | Login to an account under attack | P1 | Success after failures on the same account from any address, for an attacker who changes address |
| TW-IDN-014 | SSH keys behind a link | P1 | `sshd` follows a link in a home and the sensor does not: a way around TW-IDN-004 |
| TW-IDN-015 | Rules of sudo changed | P1 | One line gives root to an ordinary account |
| TW-EXE-001 | Which programs start | P2 | With what they were asked, as whom, and what the process ran before (ADR 0027) |
| TW-EXE-002 | Root without the right to | P2 | A flaw of the kernel or of a service gives root: seen by its effect, whatever the flaw is |
| TW-EXE-003 | Shell started by a service or by a document | P2 | A web server, a database or LibreOffice has no need of one: this is how a break-in begins |
| TW-EXE-004 | Reverse shell | P2 | A shell whose input or output is a connection: someone elsewhere types |
| TW-EXE-005 | Program in a temporary folder | P2 | Anyone can write there, so this is where things are dropped |
| TW-EXE-006 | Program that runs and whose file was removed | P2 | From a temporary folder: it does not want to be found. `tracewarden hunt` (ADR 0041) |
| TW-EXE-007 | Program that passes for another | P2 | `[kworker/0:1]` with a file, a service that is not the one it says, a `sudo` in a home, `svchost.exe` elsewhere than in Windows, `invoice.pdf.exe`. `tracewarden hunt` |
| TW-EXE-008 | Library loaded into every program | P1 | `/etc/ld.so.preload`, used by rootkits and by almost nobody else |
| TW-EXE-009 | What starts by itself changed | P1 | Cron, systemd, udev, shell profiles: how an intruder comes back after a restart |
| TW-EXE-010 | New program with more rights | P1 | The setuid or setgid bit, or a capability, anywhere on the disk (ADR 0025) |
| TW-EXE-011 | Program without a file | P2 | It was only ever in memory: nothing to find, to send or to remove |
| TW-EXE-013 | Miner of cryptocurrency | P2 | By its command, its name or, on Linux, the memory that Monero needs, whatever it says (ADR 0058). `tracewarden hunt` also looks in what starts by itself |
| TW-EXE-018 | Way to become root | P1 | The same in a home or a folder anyone can write, or on a shell or a tool that gives one |
| TW-EXE-019 | Extension of the browser from a folder | P2 | In developer mode, no store has looked at it: how thieves add one without the browser asking (ADR 0053) |
| TW-EXE-020 | Extension put in a browser without its store | P2 | From a file, by a rule, which its user cannot remove, or by another program (ADR 0053) |
| TW-EXE-021 | Extension from the store added to a browser | P2 | Low: one that sees every page is worth knowing, and honest ones get sold (ADR 0053) |
| TW-EXE-022 | Program hidden in a picture or a font | P2 | An interpreter runs a file whose name is one of a picture, a font, a sound, a video or a PDF (ADR 0057) |
| TW-EXE-023 | Program in an odd place that keeps the processor busy | P2 | A quarter of it for ten minutes, while connected to the Internet, from a cache, settings or a temporary folder: a miner that hides (ADR 0058) |
| TW-EXE-024 | Script fetched and run at once | P2 | `curl … \| sh`, or `irm … \| iex` typed in PowerShell, from anywhere but about thirty well-known tools (ADR 0059) |
| TW-EXE-025 | Command that a false page has people paste | P2 | ClickFix: it hides what it runs, leads to an address in digits, or says that one is no robot. In a terminal, in Win+R or in the bar of a folder (ADR 0059) |
| TW-EXE-026 | First run of a downloaded program | P2 | Once for each, with the site that it comes from: false copies of known programs are how most thieves come in. On Windows, not one whose maker Windows knows (ADR 0064) |
| TW-AI-002 | Booby-trapped project | P2 | A script right among the settings of an editor or an assistant was run: how the worms of 2026 go from one project to the next, each time one is opened. `tracewarden projects` says before what a project would run (ADR 0057) |
| TW-AI-003 | Assistant that reads a secret | P2 | A coding assistant, or a command that it runs, opened a key, a token or the passwords of a browser: what it reads is sent to whoever runs it. Told in the place of the usual alert (ADR 0069) |
| TW-AI-004 | Booby-trapped skill | P2 | What teaches something to a coding assistant, and hides a program, brings packages that nothing installed, runs what it fetches or has letters that nobody sees. Looked at when it is written, before an assistant reads it; `tracewarden projects` looks at all (ADR 0067) |
| TW-AI-005 | Booby-trapped skill that runs | P2 | Something of a skill of TW-AI-004 runs: an assistant did as it was told. With the button that stops it (ADR 0067) |
| TW-AI-006 | Skill with a program, or in a hurry | P2 | Some honest ones do, and false ones too: told once, for whoever installed it to know (ADR 0067) |
| TW-FIL-001 | Watched files | P1 | Files that decide who gets in and what runs are compared with what they were every 10 seconds (ADR 0017); alerts on the settings no other rule is about |
| TW-FIL-002 | Files compared with their packages | P1 | A replaced `ssh`, `ps` or library, a new setuid bit: `tracewarden verify` (ADR 0021) |
| TW-FIL-004 | Who reads your secrets | P1 | The passwords and cookies of a browser opened by something else: what thieves of credentials do (ADR 0022, ADR 0034 on Windows) |
| TW-FIL-007 | Ransomware | P1 | Photos and documents that are noise under their own name, five in a minute (ADR 0029, ADR 0034 on Windows). TW-RSP-005 stops it |
| TW-FIL-014 | Private SSH key read | P1 | It opens every machine it is for |
| TW-FIL-015 | Keyring or GnuPG key read | P1 | Stolen, their password can be guessed at leisure |
| TW-FIL-016 | Token that publishes packages read | P1 | npm, PyPI, crates.io: how the worms of npm publish themselves (ADR 0028) |
| TW-FIL-017 | Token of Git or GitHub read | P1 | It opens private code, and writes in it |
| TW-FIL-018 | Keys of a cloud or of servers read | P1 | AWS, Google Cloud, Azure, Kubernetes, the registries of Docker |
| TW-FIL-019 | Several kinds of secrets read | P1 | A tool reads its own. A thief takes all it finds, whatever program it runs as |
| TW-FIL-020 | Login of a coding assistant read | P2 | Claude Code, Codex, Gemini, Copilot, Cursor and others keep one in the home, and [thieves of passwords now look for it](https://www.security.com/threat-intelligence/aoki-infostealer-ai-targeting) (ADR 0055) |
| TW-FIL-021 | Wallet of cryptocurrency read | P2 | Programs such as Bitcoin Core or Electrum, and extensions such as MetaMask: nobody can give the money back (ADR 0055) |
| TW-FIL-022 | Open session read | P2 | Discord, Telegram, Steam, Signal and Slack stay logged in thanks to a file: copied, it opens the account without a password (ADR 0055) |
| TW-DEC-002 | Decoy opened | P2 | False passwords, a false key of a wallet and the false keys of a cloud, that `tracewarden decoys put` writes in the home: whoever opens one is searching (ADR 0056) |
| TW-SUP-001 | Malicious packages | P2 | Those of npm and of Python, compared here with the list of the OpenSSF, about 250,000 names: each as it is installed, and all with `tracewarden packages`. Downloaded only when asked, once or each day, and nothing is sent (ADR 0065, ADR 0070) |
| TW-SUP-003 | Program of no package among those of the system | P2 | By hand, they go to `/usr/local`. `tracewarden hunt` |
| TW-SUP-004 | Package that hides what it runs | P2 | What a package of npm runs when it is installed, or one of Python each time that it starts, cannot be read, or is fetched from elsewhere. Needs no list (ADR 0070) |
| TW-NET-002 | New program that others can connect to | P1 | Told once for each port, with the program (ADR 0024, ADR 0037 on Windows). On a PC, the firewall often lets it in |
| TW-NET-004 | Shell connected to another machine | P2 | A backdoor calls its owner more often than it waits: no box stops what goes out (ADR 0039) |
| TW-NET-017 | Program that looks like a backdoor | P1 | `ncat`, a program in `/tmp`, or PowerShell on Windows, that waits for connections |
| TW-NET-018 | Program in an odd place that goes to the Internet | P2 | In a cache, in settings or in `/tmp`, for the first time: where thieves of passwords hide (ADR 0039, ADR 0040 on Windows) |
| TW-NET-019 | Program of the user that goes to the Internet | P2 | Under `~/.local` or `AppData`, or among downloads, for the first time. Low: to be found when something else is wrong |
| TW-NET-020 | Tool that carries anything out | P2 | `ncat`, `socat`, `telnet`, and on Windows what runs scripts, `mshta` or `rundll32`, for the first time |
| TW-NET-021 | Program of Windows that never goes to the Internet | PW | `RegAsm`, `cmd`: thieves of passwords empty one and hide in it (ADR 0040) |
| TW-NET-022 | PowerShell connected, and not to a site | PW | Someone may be typing in it from elsewhere (ADR 0040) |
| TW-NET-023 | Program that reads every packet | P2 | BPFDoor waits this way, without an open port. `tracewarden hunt` |
| TW-NET-024 | Passwords that leave | P2 | The program that read the passwords of a browser or a keyring went to the Internet too: what a theft looks like (ADR 0047). TW-RSP-007 stops it |
| TW-NET-025 | Keys and tokens that leave | P2 | The same with an SSH key, or a token of npm, GitHub or a cloud (ADR 0047) |
| TW-NET-026 | Someone can control this machine | P2 | AnyDesk, TeamViewer and more than 50 others, by their name or by what their maker wrote in them: what false technical supports have people install (ADR 0052). TW-RSP-009 stops it |
| TW-NET-027 | A tool to control this machine was there before | P2 | Told once, when Tracewarden first looks, and never stopped (ADR 0052) |
| TW-NET-028 | Firewall turned off | P2 | By a command, a setting of Windows, or a service that does not come back: firewalld, ufw, nftables, iptables, and the firewall of Windows (ADR 0054) |
| TW-NET-029 | Firewall that lets anyone in | P2 | It is still on: the way in is open by default, or a rule lets anyone reach any program or the remote desktop (ADR 0054) |
| TW-NET-030 | Decoy opened by what goes to the Internet | P2 | As TW-NET-024, for a decoy. Nothing is stopped for it: what copies documents to a cloud does this too (ADR 0056) |
| TW-NET-031 | Booby-trapped project that goes to the Internet | P2 | The script of TW-AI-002 went out: with the keys of whoever opened the project, or to bring something in (ADR 0057) |
| TW-NET-032 | New certificate that can vouch for any site | P2 | A root certificate added to the machine or to someone, with the name that it gives itself and the command that added it (ADR 0060) |
| TW-NET-033 | Web that goes through another machine | P2 | A proxy, or a file that says which, on the Internet (ADR 0060) |
| TW-NET-034 | Unknown server of names | P2 | A DNS written by hand, that is none of those that people choose (ADR 0060) |
| TW-NET-035 | Site sent elsewhere, or kept away | P2 | A line of the file `hosts` for a site, or against an antivirus and updates (ADR 0060) |
| TW-PHY-001 | What is plugged into USB | P1 | Each device never seen on this machine is told once, with what the kernel lets it do (ADR 0020, ADR 0036 on Windows) |
| TW-PHY-006 | Who opens the webcam or the microphone | P1 | A program that is not made for it opened one (ADR 0023). On Windows too, from what it writes for its own settings |
| TW-PHY-013 | New device that can type | P1 | A key that looks like a USB stick can type commands faster than anyone reads |
| TW-PHY-014 | USB stick that can also type | P1 | Attack tools do both, and very few honest devices |
| TW-PHY-015 | Program that listens to the keyboard | P2 | What is typed goes to it as well, passwords first. Programs made for it are left out (ADR 0048) |
| TW-PHY-016 | Program that records the screen | P2 | It sees all that you see. On Linux, through PipeWire and in your session, as `tracewarden capture`; on Windows, from what it says of itself (ADR 0048) |
| TW-PHY-017 | Program that reads all that is copied | PW | Each copy as soon as it is made, where a paste comes later. Linux does not say who does (ADR 0048) |
| TW-PHY-018 | Script that listens or records the screen | PW | What is installed for everyone is left out of TW-PHY-015 and TW-PHY-016, but not Python, Node or PowerShell (ADR 0048) |
| TW-KRN-002 | Hidden module of the kernel | P2 | Loaded, and left out of a list, or without a file. `tracewarden hunt` |
| TW-KRN-006 | Function of the kernel replaced | P2 | What rootkits of these years do to lie about files and processes. `tracewarden hunt` |
| TW-KRN-007 | Hidden process | P2 | The kernel answers for it, and `/proc` does not show it. `tracewarden hunt` |
| TW-SVC-001 | Web attacks | P1 | Requests in the logs of nginx and Apache that look like attacks, several from one address (ADR 0018) |
| TW-SVC-002 | Probing of a site | P1 | Many pages that do not exist asked for by one address |
| TW-SVC-009 | Secret file served | P1 | `/.env` or a dump was given: its passwords are known |
| TW-SVC-010 | Web attack that seems to have worked | P1 | A path out of the site, or a web shell, answered with 200 |
| TW-SVC-011 | Guessing the password of a site | P1 | Many failed logins on web pages from one address |
| TW-RSP-001 | Bans | P1 | Shuts out the address of an attacker, longer each time. Simulated for now: `tracewarden bans` (ADR 0019) |
| TW-RSP-002 | Addresses never banned | P1 | This machine, private networks, those the owner allows, and where a key logs in from |
| TW-RSP-004 | Simulation | P1 | What would have been blocked, and who would have been locked out, before anything is |
| TW-RSP-005 | Ransomware is paused | P1 | The program that encrypts files gets `SIGSTOP`: it keeps its memory, and a mistake is undone by one command. Windows cannot pause: there it is ended, and what it had not saved is lost (ADR 0035). Simulated until the owner says otherwise (TW-RSP-013): `tracewarden pauses` (ADR 0030) |
| TW-RSP-006 | It is normal | P1 | The owner approves one program or one script, for one thing, with the password of an administrator: `tracewarden approve`, or a button of the application. The alert comes back if the file changes (ADR 0049) |
| TW-RSP-007 | Thieves of passwords are stopped | P2 | The program that read passwords and goes out is paused, and its connections closed. On Windows it is ended when it reads, and kept out of the network. Simulated until the owner says otherwise, with TW-RSP-013 (ADR 0050) |
| TW-RSP-008 | Cut the network | P1 | One click, or `tracewarden internet off`, without a password. A restart gives it back, or the password of an administrator (ADR 0051) |
| TW-RSP-009 | Remote control waits for a yes | P2 | Such a tool is paused, or closed and kept out of the network on Windows, until its owner allows it with the password of an administrator. From the first day: there is nothing to learn from a simulation (ADR 0052) |
| TW-RSP-010 | Stop this program | P1 | A button under an alert, or `tracewarden stop NUMBER`: the program that it is about is paused, or ended on Windows, with all that it started. No password for one's own programs, the one of an administrator for the others (ADR 0061) |
| TW-RSP-011 | Set aside what starts it again | P1 | Under an alert, or `tracewarden clean NUMBER`: units, `crontab`, shortcuts, lines of a shell, the registry, planned tasks and services that would start its programs again. Nothing is deleted, and each can be put back (ADR 0063) |
| TW-RSP-013 | Stop for real | P1 | One click, or `tracewarden stopping on`, with the password of an administrator: ransomware and thieves of passwords are stopped, and no longer only told. Tracewarden counts the days without a mistake, and proposes it after fourteen (ADR 0066) |
| TW-WIN-001 | Protections of Windows | PW | Antivirus, tamper protection, account control, SmartScreen, in `tracewarden audit` (ADR 0031); an alert when the antivirus is turned off or told to look away |
| TW-WIN-002 | New account or administrator | PW | How an intruder comes back with a password of their own |
| TW-WIN-003 | Something suspicious that starts by itself | PW | A service, a task, a `Run` key or the Startup folder, with a command line, a script or a temporary file. `tracewarden hunt` looks at what was there before, and in rarer places: WMI, the login screen, hidden tasks |
| TW-WIN-004 | Event log of Windows | PW | Read by `tw-core` (ADR 0032); an alert when a log is emptied, which hides what came before |
| TW-WIN-005 | Passwords guessed from the network | PW | Remote Desktop and shared files; `tracewarden audit` says whether Remote Desktop is on |
| TW-WIN-009 | Fetched and run at once | PW | PowerShell, `mshta`, `certutil`: the tools of Windows bring in the rest of the attack |
| TW-WIN-011 | Theft of the passwords of a session | PW | A copy of the memory of LSASS; its protection is in `tracewarden audit` |
| TW-WIN-012 | Backups deleted | PW | What nearly every ransomware does just before it encrypts |
| TW-WIN-015 | Session opened after refused passwords | PW | Critical when the account is one of those tried |
| TW-WIN-016 | Command line opened by a document | PW | A booby-trapped Word or PDF file: how most break-ins of offices begin |
| TW-WIN-017 | What the antivirus found | PW | In the same place as the rest, with what came before |
| TW-WIN-018 | Passwords guessed at the keyboard | PW | On the login screen, or to become an administrator |
| TW-WIN-019 | Hidden PowerShell command | PW | `-EncodedCommand`, shown decoded |
| TW-SELF-008 | Detection state saturation | P1 | A rule that drops tracked keys, or an engine that drops events, under load says so, since an attacker can flood it to hide (ADR 0012, ADR 0013) |
| TW-SELF-009 | Rules refused at load | P1 | A rule file that is unsafe or broken is skipped and reported, never silently missing (ADR 0013) |
| TW-SELF-010 | Alerts not written | P1 | An alert the journal could not take is kept, retried and, if lost, reported (ADR 0013) |
| TW-SELF-011 | Settings of Tracewarden changed | P1 | Removing a rule is simpler than hiding from it |
| TW-SELF-012 | List of what is normal changed | P1 | No approval goes unseen (ADR 0049) |
| TW-SELF-013 | What is stopped for real changed | P1 | Nobody goes back to the simulation unseen (ADR 0066) |
| TW-AUD-005 | Is someone already inside? | P2 | `tracewarden hunt`: what starts by itself, who can come in, what hides, what was replaced. Each sign says when it is honest (ADR 0041). On Windows, who signed each program takes the place of packages (ADR 0042) |
| TW-UI-006 | Desktop application | P1 | A window for whoever does not live in a terminal: what is to look at, what it means, what to do. It opens no port (ADR 0026) |
| TW-UI-007 | Report a false alarm | P1 | A button under each alert, or `tracewarden report NUMBER`: a text for GitHub, without the name, the folders, the addresses or the commands of its owner. Nothing is sent (ADR 0068) |
| TW-PRF-001 | Profiles | P1 | A PC, a server or a lab: how serious each alert is there, with the reason. No protection is turned off (ADR 0043) |
| TW-PRF-002 | Severities of the owner | P1 | `[severity]` in the configuration has the last word, rule by rule |

## Ideas for later

Noted so as not to be lost. What is above comes first.

An attack led by an artificial intelligence often leaves the same traces as any other: passwords read, files encrypted, a door left open. What is above sees those. These are about the tools of artificial
intelligence that a PC now has, and which attackers have begun to use.

| ID | Idea | Why it matters |
| --- | --- | --- |
| TW-AI-007 | Assistants inside editors | Cursor and VS Code run commands for their assistant and for whoever types, in the same terminal: TW-AI-003 cannot tell them apart yet |

The detailed tables, one per domain, will be imported into `docs/catalogue/` as the work starts.
