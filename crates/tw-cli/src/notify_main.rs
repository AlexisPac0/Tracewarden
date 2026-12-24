//! `tracewarden-notify`: `tracewarden watch --notify` without a window, for the session of a user of Windows.
//!
//! There, a program either has a terminal or has none, for good. On Linux, the same command as a unit of the session does it.

#![cfg_attr(windows, windows_subsystem = "windows")]

use std::path::Path;
use std::process::ExitCode;

use tw_cli::session;
use tw_schema::alert::Severity;

fn main() -> ExitCode {
    // Nobody reads what it says.
    session::run(
        Path::new(tw_api::DEFAULT_SOCKET),
        Severity::Medium,
        true,
        |_| Ok(()),
    )
    .unwrap_or(ExitCode::FAILURE)
}
