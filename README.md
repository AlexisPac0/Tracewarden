# Tracewarden

**See every access, trace every attack.**

Tracewarden watches your PC, with Linux or Windows, for what attackers do: guess a password, read your cookies, encrypt your files, leave a way back in. It says so in plain words, and explains what to do. Open source, written in Rust, and
everything stays on the machine.

[![CI](https://github.com/AlexisPac0/Tracewarden/actions/workflows/ci.yml/badge.svg)](https://github.com/AlexisPac0/Tracewarden/actions/workflows/ci.yml)
[![Latest version](https://img.shields.io/github/v/release/AlexisPac0/Tracewarden)](https://github.com/AlexisPac0/Tracewarden/releases/latest)
![License: Apache-2.0 OR MIT](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue)

![Someone installs a package of npm. A notification says at once that it is known as malicious. The application then shows what it did, step by step: its script read the passwords of the browser and went to the Internet. One click stops it.](docs/images/demo.gif)

*The application, with an invented attack on an invented PC.*

## Install

**[Download the latest version](https://github.com/AlexisPac0/Tracewarden/releases/latest)**: a package for Fedora, an installer for Windows 10 and 11. Elsewhere, from the sources. [docs/INSTALL.md](docs/INSTALL.md) has the details.

> **Status: alpha.** It watches and warns. The one thing that it stops without being asked is a tool that lets someone else control your PC, until you say that it is yours. It has not run for weeks on many PCs yet: expect a false alarm now and then. It replaces neither an antivirus nor a backup.

## What it sees today

| | Linux | Windows |
| --- | :---: | :---: |
| Passwords being guessed, and the one that worked | SSH, `sudo`, login screen | Remote Desktop, shared files, keyboard |
| Programs that read your passwords, cookies, SSH keys and tokens, the login of your coding assistant, a wallet, or your Discord, Telegram and Steam sessions | ✓ | ✓ |
| A program that searches your files for passwords: it opens a false one, once `tracewarden decoys put` has written them | ✓ | ✓ |
| A project that runs a hidden script as soon as an editor or a coding assistant opens it | ✓ | ✓ |
| A package of npm or Python that is known as malicious, or that hides what it runs, as it is installed | ✓ | ✓ |
| A skill that has your coding assistant run a hidden program | ✓ | ✓ |
| A coding assistant that opens your private keys, your tokens or the passwords of your browser | ✓ | ✓ |
| A false copy of a known program: the first run of what you downloaded, with the site that it comes from | ✓, in your folder of downloads | ✓, unless its maker is known |
| A program that takes your passwords away | ✓, and pauses it if you ask | ✓, and ends it if you ask |
| Files being encrypted by a ransomware | ✓, and pauses it if you ask | ✓, and ends it if you ask |
| A tool that lets someone control your PC, as false technical supports have you install | ✓, and pauses it until you allow it | ✓, and closes it until you allow it |
| An extension that a program slipped into a browser | ✓ | ✓ |
| A command that a false page had you paste, to "prove that you are human" | ✓, in a terminal | ✓, in Win+R or PowerShell |
| A program that mines cryptocurrency on your electricity | ✓, even one that hides it | ✓ |
| The firewall that is turned off, or told to let anyone in | ✓ | ✓ |
| What has your bank open elsewhere: a false root certificate, a proxy, a DNS, the file `hosts` | ✓ | ✓ |
| Suspicious programs: a shell given to someone else, a hidden command | ✓ | ✓ |
| A program that becomes root without the right to | ✓ | |
| What starts by itself, new accounts, changed settings | ✓ | ✓ |
| A USB device that types, a program that films or listens | ✓ | ✓ |
| A program that listens to the keyboard, or records the screen | ✓ | ✓, and one that reads all that you copy |
| Programs that let others in, or go to the Internet from an odd place | ✓ | ✓ |
| Attacks on a web site, in the logs of nginx and Apache | ✓ | |
| Bans of the addresses that attack | simulated | |

No tool sees everything. [docs/COVERAGE.md](docs/COVERAGE.md) compares it with the public list of what attackers do, and says what is **not** seen.

And when you ask:

| Command | Answers |
| --- | --- |
| `tracewarden audit` | How well is this machine set up? A score out of 100, with what to fix |
| `tracewarden hunt` | Is someone already inside? |
| `tracewarden verify` | Did someone replace a program? Linux only |
| `tracewarden ports`, `devices`, `capture` | What is open, plugged in, filming, now? |
| `tracewarden internet off` | Cut the network, now. Also a button of the application |
| `tracewarden story NUMBER` | What happened around an alert: what started its program, and what each did. The application shows it too |
| `tracewarden stop NUMBER` | Stop the program of an alert, with all that it started. Also a button of the application |
| `tracewarden clean NUMBER` | What would start the program of an alert again, and set it aside. Nothing is deleted. Also a button of the application |
| `tracewarden stopping` | Are ransomware and thieves of passwords stopped, or only told? `on` stops them, and the application proposes it after two weeks without a mistake |
| `tracewarden packages` | Is one of my npm or Python packages known to be malicious? The list is downloaded only when you ask, once or each day, and nothing is sent |
| `tracewarden report NUMBER` | What to say of a false alarm on GitHub, without your name, your folders or your addresses. Nothing is sent. Also a button of the application |
| `tracewarden learn` | How does this attack work, how do I defend, how do I try it at home? 42 sheets, in English and in French |

## Why Tracewarden

- **It explains.** An alert says what happened, whether it may have been you, and what to do. It is made to be read by someone whose job it is not.
- **What is yours, you say once.** A script of yours raises an alert: one click, the password of an administrator, and it does not any more. Only this script, for this one thing, until its file changes.
- **Local first.** It works offline. It opens one connection, and only if you ask: to download the public list of malicious packages, once or each day. Nothing about your PC leaves it. No account, no telemetry, ever.
- **It warns first, and acts when you decide.** What it would have done is shown before it does anything. One exception: whoever has you install AnyDesk on the phone leaves you no time to decide, so Tracewarden stops it first and asks after.
- **It trusts itself little.** Two small processes have privileges. What reads the text that an attacker may have written has none.
- **It is tested by attacking it.** The CI does what an intruder would on Fedora and on Windows, and looks for the alerts.

## How it works

```text
 sources (eBPF, journald,       tw-sensor            tw-core (unprivileged)          tw-act
 fanotify, udev, network) ───▶  root, minimal  ───▶  bus · rules · correlation  ───▶ root, closed list
                                collect, normalise   journal · local API              of actions
                                                     ◀──▶ terminal, application
```

On Windows, the event log takes the place of the first column. Details in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Roadmap

What is above exists. This is where it goes. The [catalogue](docs/FEATURES.md) has about 200 ideas, each with an ID such as `TW-EXE-002`: those that exist are in its [last table](docs/FEATURES.md#added-with-the-code).

| Phase | Content | Exit gate |
| --- | --- | --- |
| P0 Foundations | Workspace, CI, event schema, bus, storage, `status` | CI green on 3 kernels, one event flows from sensor to journal |
| P1 Level 1 (v0.1) | SSH and web logs, brute force, file integrity, bans, notifications, score out of 100, profiles, RPM package, desktop application | Runs two weeks on real machines with no blocking false positive |
| P2 Kernel sensors | eBPF: exec, network per process, privilege escalation, persistence, secret reads, `hunt` | 15 ATT&CK techniques detected by automated tests |
| P3 Engine and graph | Correlation, Sigma rules, provenance graph, training mode, web dashboard | A simulated attack rebuilt end to end in the graph |
| P4 Deep | Memory, rootkits, TPM attestation, supply chain, active defense, multi-host, profile hub | – |
| PW Windows | Audit, logins, programs, services, passwords, ransomware, webcam, USB, ports, notifications and application: done. Then ETW, no kernel driver | – |
| P5 Research | Hypervisor introspection, graph neural networks, hardware attacks | – |

Versions 0.1 to 0.5 come before the gate of P1: two weeks on real machines are what they are for.

## Building from source

Requirements: Linux (or Windows, see [docs/INSTALL.md](docs/INSTALL.md#on-windows)), `clang`, [rustup](https://rustup.rs) (the toolchain is pinned in `rust-toolchain.toml`).

```sh
git clone https://github.com/AlexisPac0/Tracewarden.git
cd Tracewarden
git config core.hooksPath .githooks   # commit message and pre-commit checks
cargo xtask build
cargo test --workspace
cargo run -p tw-cli -- --help
```

What runs in the kernel is compiled by `clang`. Its tests run in a virtual machine: `cargo xtask vm-test`.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md). Branches and commits follow GitHub Flow and Conventional Commits.

## Security

Found a vulnerability in Tracewarden itself? Report it privately, see [SECURITY.md](SECURITY.md).

Tracewarden only ever targets machines you own. Attack simulations refuse any host that is not explicitly listed as a lab target.

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. The eBPF programs in `crates/tw-ebpf` are licensed under [GPL-2.0](LICENSE-GPL-2.0) or [MIT](LICENSE-MIT), because the Linux kernel refuses programs that use GPL-only helpers without a GPL-compatible license.
