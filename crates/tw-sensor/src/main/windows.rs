//! The sensor on Windows: no source yet (ADR 0031).

use std::process::ExitCode;

pub(super) fn main() -> ExitCode {
    eprintln!("tw-sensor: nothing is watched on Windows in this version");
    ExitCode::FAILURE
}
