//! What Windows does another way (ADR 0031).

use std::path::Path;
use std::process::ExitCode;

pub(crate) fn verify(_: bool, _: bool, _: &Path) -> ExitCode {
    eprintln!("tracewarden: Windows does this itself: run `sfc /scannow` as an administrator");
    ExitCode::FAILURE
}
