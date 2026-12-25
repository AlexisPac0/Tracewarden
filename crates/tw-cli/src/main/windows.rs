//! What Windows does another way (ADR 0031).

use std::path::Path;
use std::process::ExitCode;

use tw_cli::hunt;

use crate::print;

pub(crate) fn verify(_: bool, _: bool, _: &Path) -> ExitCode {
    eprintln!("tracewarden: Windows does this itself: run `sfc /scannow` as an administrator");
    ExitCode::FAILURE
}

/// Looks for signs that someone is already inside.
pub(crate) fn hunt(json: bool, all: bool, root: &Path) -> ExitCode {
    if root != Path::new("/") {
        eprintln!(
            "tracewarden: on Windows, only this machine can be looked at: what it starts is in its registry, which is not read from another"
        );
        return ExitCode::FAILURE;
    }
    let found = hunt::hunt();
    print(&if json {
        hunt::render_json(&found)
    } else {
        hunt::render_text(&found, all)
    })
}
