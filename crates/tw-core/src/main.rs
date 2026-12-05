//! `tw-core`: the unprivileged Tracewarden daemon.
//!
//! Runs as the dedicated `tracewarden` user with no capabilities. It receives normalised events
//! from `tw-sensor`, evaluates rules, keeps the provenance graph and storage, serves the local
//! API, and sends signed action requests to `tw-act`. See `docs/ARCHITECTURE.md`.
//!
//! Status: the event bus is in the library (`tw_core::bus`); this binary is not wired yet.

use std::process::ExitCode;

fn main() -> ExitCode {
    eprintln!(
        "tw-core {} (schema {}): not implemented yet, see the roadmap in README.md",
        env!("CARGO_PKG_VERSION"),
        tw_engine::SUPPORTED_SCHEMA
    );
    ExitCode::FAILURE
}
