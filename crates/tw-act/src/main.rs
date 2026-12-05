//! `tw-act`: the privileged Tracewarden actuator.
//!
//! Executes a closed list of actions (ban an IP, suspend or stop a process, quarantine a file,
//! snapshot a VM) only on requests signed by `tw-core`, and logs every action. It must stay
//! small enough to be audited line by line.
//!
//! Status: placeholder. nftables bans with allowlist and dry-run mode land in phase P1.

use std::process::ExitCode;

fn main() -> ExitCode {
    eprintln!(
        "tw-act {}: not implemented yet, see the roadmap in README.md",
        env!("CARGO_PKG_VERSION")
    );
    ExitCode::FAILURE
}
