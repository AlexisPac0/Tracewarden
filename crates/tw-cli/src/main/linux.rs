//! What Linux does another way.

use std::path::Path;
use std::process::ExitCode;

use tw_cli::{hunt, verify};

use crate::print;

/// Looks for signs that someone is already inside.
pub(crate) fn hunt(json: bool, all: bool, root: &Path) -> ExitCode {
    // Nothing found where there is nothing is no answer.
    if !root.join("etc").is_dir() {
        eprintln!(
            "tracewarden: {} is not the disk of a machine: there is no etc in it. On Fedora, mount it with `-o ro,subvol=root`",
            root.display()
        );
        return ExitCode::FAILURE;
    }
    let found = hunt::hunt(root);
    print(&if json {
        hunt::render_json(&found)
    } else {
        hunt::render_text(&found, all)
    })
}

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
