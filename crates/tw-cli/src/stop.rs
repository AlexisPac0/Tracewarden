//! `tracewarden stop` (TW-RSP-010, ADR 0061): stops the program that an alert is about, with what it started.
//!
//! `tw-core` knows which one it is, and `tw-act` stops it. Only the number of the alert goes there.

use std::path::Path;

use tw_api::StoppedStatus;

use crate::pauses::SERVICE;
use crate::status::{self, escape};

/// Has the program of the alert `alert` stopped, through `tw-core` at `socket`. Gives what to print.
///
/// # Errors
///
/// Fails if nothing was stopped, with why.
pub fn stop(socket: &Path, alert: u64) -> Result<String, String> {
    let done = status::stop(socket, alert).map_err(|error| error.to_string())?;
    said(&done, alert)
}

/// The same, then ends it for good: it was only paused.
///
/// # Errors
///
/// As [`stop`], or if it cannot be ended.
#[cfg(unix)]
pub fn end(socket: &Path, alert: u64) -> Result<String, String> {
    let done = status::stop(socket, alert).map_err(|error| error.to_string())?;
    let told = said(&done, alert)?;
    if done.state == "paused" {
        crate::pauses::end(&done.pid.to_string())
    } else {
        Ok(told)
    }
}

/// What was done, for a person to read.
///
/// # Errors
///
/// Fails if nothing was, with why.
pub fn said(done: &StoppedStatus, alert: u64) -> Result<String, String> {
    if !done.is_done() {
        return Err(why(&done.state));
    }
    let pid = done.pid;
    let program = match &done.program {
        Some(program) => format!("{} (process {pid})", escape(program.as_str())),
        None => format!("The process {pid}"),
    };
    let with = [
        some(
            done.others,
            "with 1 program that it started",
            "with {} programs that it started",
        ),
        some(
            done.closed,
            "and 1 connection closed",
            "and {} connections closed",
        ),
    ];
    let with: String = with
        .iter()
        .flatten()
        .map(|part| format!(", {part}"))
        .collect();
    let mut text = match &*done.state {
        "paused" => format!(
            "{program} is paused{with}.\n    To let it go on: tracewarden resume {pid}\n    To end it:       tracewarden stop {alert} --end\n"
        ),
        "shut_out" => format!(
            "{program} is kept out of the network. It goes on without it: it is a service, that Windows would start again.\n"
        ),
        _ => format!("{program} is ended{with}.\n"),
    };
    if done.shut_out {
        text += "It may not go to the network any more, if something starts it again. `tracewarden pauses` says how to let it in.\n";
    }
    let left = some(
        done.left,
        "1 program that it started belongs to someone else, and goes on",
        "{} programs that it started belong to someone else, and go on",
    );
    if let Some(left) = left {
        text += &format!("{left}: run this with sudo to stop them too.\n");
    }
    Ok(text)
}

/// `one`, or `many` with the number in it; `None` for zero.
fn some(number: u32, one: &str, many: &str) -> Option<String> {
    match number {
        0 => None,
        1 => Some(one.to_owned()),
        number => Some(many.replace("{}", &number.to_string())),
    }
}

/// Why nothing was stopped.
fn why(state: &str) -> String {
    match state {
        "not_yours" => "it belongs to someone else: run this with sudo".to_owned(),
        "gone" | "another" => "it is over already. What it started may still be there: look at the alerts that came after".to_owned(),
        "system" if cfg!(windows) => "it is a service: stop it in the services of Windows".to_owned(),
        "system" => "it is a service of the system: stop it with `systemctl stop`".to_owned(),
        "vital" => "this session, or Tracewarden, lives by it".to_owned(),
        "desktop" => "it is a part of the desktop, which would go away with it".to_owned(),
        "too_many" => "too many were stopped in the last minute: try again a little later".to_owned(),
        "no_actor" => format!("tw-act is not there: nothing can be stopped. See `{SERVICE}`"),
        "no_alert" => "no alert has this number: `tracewarden watch` shows them".to_owned(),
        "no_process" => "this alert does not say which program did it: it cannot be stopped from here".to_owned(),
        "failed" => "the system refused, or did not answer in time: the log of tw-act says why".to_owned(),
        other => escape(other),
    }
}

#[cfg(test)]
mod tests {
    use tw_schema::FilePath;

    use super::*;

    fn done(state: &str) -> StoppedStatus {
        StoppedStatus {
            state: state.to_owned(),
            pid: 42,
            program: Some(FilePath::new("/tmp/x").unwrap()),
            ..StoppedStatus::default()
        }
    }

    #[test]
    fn what_was_done_is_said_with_how_to_undo_it() {
        assert_eq!(
            said(&done("paused"), 812).unwrap(),
            "/tmp/x (process 42) is paused.
    To let it go on: tracewarden resume 42
    To end it:       tracewarden stop 812 --end\n"
        );
        let all = StoppedStatus {
            others: 2,
            closed: 1,
            left: 1,
            ..done("paused")
        };
        let text = said(&all, 812).unwrap();
        assert!(
            text.starts_with(
                "/tmp/x (process 42) is paused, with 2 programs that it started, and 1 connection closed.\n"
            ),
            "{text}"
        );
        assert!(text.contains("1 program that it started belongs to someone else"));
        let out = StoppedStatus {
            shut_out: true,
            others: 1,
            ..done("ended")
        };
        let text = said(&out, 812).unwrap();
        assert!(text.contains("is ended, with 1 program that it started.\nIt may not go"));
        let unknown = StoppedStatus {
            program: None,
            ..done("ended")
        };
        assert_eq!(said(&unknown, 1).unwrap(), "The process 42 is ended.\n");
    }

    #[test]
    fn each_reason_has_its_words() {
        for state in [
            "not_yours",
            "gone",
            "another",
            "system",
            "vital",
            "desktop",
            "too_many",
            "failed",
            "no_actor",
            "no_alert",
            "no_process",
        ] {
            let why = said(&done(state), 1).unwrap_err();
            assert!(why.contains(' '), "{state}: {why}");
        }
        assert!(!said(&done("\u{1b}[2J"), 1).unwrap_err().contains('\u{1b}'));
    }
}
