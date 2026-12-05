//! `tw-sensor`: the privileged Tracewarden collector.
//!
//! Loads the eBPF programs, reads journald, fanotify, udev and network sources, normalises
//! events and forwards them to `tw-core` over a Unix socket. It keeps as little logic as
//! possible: parsing and analysis belong to the unprivileged `tw-core`.
//!
//! Status: placeholder. The journald sensor lands in phase P1, eBPF probes in phase P2.

use std::process::ExitCode;

fn main() -> ExitCode {
    eprintln!(
        "tw-sensor {}: not implemented yet, see the roadmap in README.md",
        env!("CARGO_PKG_VERSION")
    );
    ExitCode::FAILURE
}
