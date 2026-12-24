//! What only Linux has: packages that say what each file was.

use std::path::Path;
use std::process::ExitCode;

use tw_cli::verify;

use crate::print;

/// Compares the files with what their packages installed.
pub(crate) fn verify(json: bool, all: bool, root: &Path) -> ExitCode {
    match verify::compare(root) {
        Ok(found) => print(&if json {
            verify::render_json(&found)
        } else {
            verify::render_text(&found, all)
        }),
        Err(error) => {
            eprintln!("tracewarden: {error}");
            ExitCode::FAILURE
        }
    }
}
