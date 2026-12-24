# Tracewarden

**See every access, trace every attack.**

Tracewarden is an open-source, local-first defense agent for Linux and Windows. It watches a machine from the USB port to the hypervisor, audits it in depth on demand, and explains every attack it catches.

[![CI](https://github.com/AlexisPac0/Tracewarden/actions/workflows/ci.yml/badge.svg)](https://github.com/AlexisPac0/Tracewarden/actions/workflows/ci.yml)
![License: Apache-2.0 OR MIT](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue)

![The desktop application: "Your PC is watched. Three things to look at.", the last 24 hours, the webcam, the ports, USB and a score](docs/images/app-home.png)

> **Status: pre-alpha.** It watches and warns, and blocks nothing yet. It is built from source: see [Install](#install).

## Why Tracewarden

Most pieces of Tracewarden exist somewhere else: eBPF sensors, audit scripts, honeypots, IP blocklists. Tracewarden brings them into **one local tool for one machine or a homelab**:

- **Real time and on demand.** A daemon watches continuously; `tracewarden audit` and `tracewarden hunt` answer "am I exposed?" and "am I already compromised?".
- **Local first.** Everything works offline. Every connected feature (blocklists, reputation lookups, notifications) is off until you turn it on. No telemetry, ever.
- **Detect first, block when you decide.** Every rule starts in dry-run mode; blocking is enabled rule by rule.
- **It teaches.** Every alert comes with a sheet: what happened, how the attack works, how to defend against it, how to reproduce it in a lab.
- **Coverage is measured, not claimed.** Simulated attacks check which MITRE ATT&CK techniques are really detected.

## Flagship features

| Feature | What it changes |
| --- | --- |
| Provenance graph | Every process, file and connection is linked to its cause, so an alert arrives with the full story of the attack. |
| Generic privilege escalation | Detects a process gaining root without a legitimate path, whatever exploit was used, including unknown ones. |
| Hypervisor-level monitoring | Reads a VM's memory from the Proxmox host, where a rootkit inside the VM cannot hide or switch it off. |
| Learning mode | Explains each alert and measures detection coverage technique by technique. |

The full catalogue holds about 200 features, each with a stable ID such as `TW-EXE-002`. See [docs/FEATURES.md](docs/FEATURES.md).

## How it works

```text
 sources (eBPF, journald,       tw-sensor            tw-core (unprivileged)          tw-act
 fanotify, udev, network) ───▶  root, minimal  ───▶  bus · rules · correlation  ───▶ root, closed list
                                collect, normalise   provenance graph · storage       of actions, signed
                                                     local API ◀──▶ terminal, app     requests only
```

Only two small processes run with privileges; all parsing and analysis run without any. Details in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Roadmap

| Phase | Content | Exit gate |
| --- | --- | --- |
| P0 Foundations | Workspace, CI, event schema, bus, storage, `status` | CI green on 3 kernels, one event flows from sensor to journal |
| P1 Level 1 (v0.1) | SSH and web logs, brute force, file integrity, bans, notifications, score out of 100, profiles, RPM package, desktop application | Runs two weeks on real machines with no blocking false positive |
| P2 Kernel sensors | eBPF: exec, network per process, privilege escalation, persistence, secret reads, `hunt` | 15 ATT&CK techniques detected by automated tests |
| P3 Engine and graph | Correlation, Sigma rules, provenance graph, training mode, web dashboard | A simulated attack rebuilt end to end in the graph |
| P4 Deep | Memory, rootkits, TPM attestation, supply chain, active defense, multi-host, profile hub | – |
| PW Windows | Audit, logins, programs, services, passwords, ransomware, webcam, USB, ports, notifications and application: done. Then ETW, no kernel driver | – |
| P5 Research | Hypervisor introspection, graph neural networks, hardware attacks | – |

## Install

[docs/INSTALL.md](docs/INSTALL.md): with a package on Fedora, from the sources elsewhere and on Windows, with or without the desktop application. `tracewarden audit` works without installing
anything: `cargo run --release -p tw-cli -- audit`.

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
