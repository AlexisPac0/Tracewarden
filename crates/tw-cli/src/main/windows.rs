//! What Windows does another way (ADR 0031).

use std::path::Path;
use std::process::ExitCode;

use tw_cli::words::Words;
use tw_cli::{approve, dialog, hunt};
use tw_engine::approve::Asked;

use crate::print;

/// Asks in a window whether `asked` is normal.
pub(crate) fn confirms_in_a_window(asked: &Asked) -> Result<bool, String> {
    let words = Words::of_this_session().map_err(|error| error.to_string())?;
    dialog::ask(&approve::ask_in(&words, asked)?)
        .map_err(|error| format!("cannot show a window: {error}"))
}

/// Says in a window what went wrong.
pub(crate) fn tell_in_a_window(error: &str) {
    if let Err(why) = dialog::tell(error) {
        eprintln!("tracewarden: cannot show a window: {why}");
    }
}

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
