//! What Windows does another way (ADR 0031).

use std::path::Path;
use std::process::ExitCode;

use tw_cli::words::Words;
use tw_cli::{approve, dialog, hunt, pauses};
use tw_engine::approve::Asked;
use tw_os::network::KeptOut;
use tw_schema::stopping::Threat;

use crate::print;

/// Asks in a window whether `asked` is normal.
pub(crate) fn confirms_in_a_window(asked: &Asked) -> Result<bool, String> {
    ask(&approve::ask_in(&words()?, asked)?)
}

/// Asks in a window whether to give the network back.
pub(crate) fn asks_to_give_back() -> Result<bool, String> {
    ask(&words()?.give_back())
}

/// Asks in a window whether to let the program `what` go to the network again.
pub(crate) fn asks_to_let_in(what: &str) -> Result<bool, String> {
    let kept = pauses::shut_out(what)?;
    ask(&words()?.let_in(kept.program.as_str(), kept.named))
}

/// Asks in a window whether to set `places` aside.
pub(crate) fn asks_to_set_aside(places: &[&str]) -> Result<bool, String> {
    ask(&words()?.set_aside(places))
}

/// Asks in a window whether to put what was at `place` back.
pub(crate) fn asks_to_put_back(place: &str) -> Result<bool, String> {
    ask(&words()?.put_back(place))
}

/// Asks in a window whether to stop `threats` for real, or only to say it.
pub(crate) fn asks_to_choose(threats: &[Threat], is_real: bool) -> Result<bool, String> {
    ask(&words()?.stopping(threats, is_real))
}

/// The programs kept out of the network.
pub(crate) fn shut_out() -> Vec<KeptOut> {
    tw_os::network::shut_out_programs().unwrap_or_else(|error| {
        eprintln!("tracewarden: cannot see who is kept out of the network: {error}");
        Vec::new()
    })
}

fn words() -> Result<Words, String> {
    Words::of_this_session().map_err(|error| error.to_string())
}

fn ask(text: &str) -> Result<bool, String> {
    dialog::ask(text).map_err(|error| format!("cannot show a window: {error}"))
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
