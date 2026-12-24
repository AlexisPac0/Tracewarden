//! What only Linux has: PipeWire, and packages that say what each file was.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use tw_cli::capture::follow::Follower;
use tw_cli::capture::{self, Finder, Heard, Judge, Now};
use tw_cli::verify;
use tw_cli::watch::News;

use crate::print;

/// Says who uses the devices, as far as it can be known: what it cannot see is an error, after what it saw.
pub(crate) fn capture(json: bool) -> ExitCode {
    let Now { users, pipewire } = match capture::now() {
        Ok(now) => now,
        Err(error) => {
            eprintln!("tracewarden: {error}");
            return ExitCode::FAILURE;
        }
    };
    let printed = if json {
        print(&capture::render_json(&users))
    } else if users.is_empty() && pipewire.is_some() {
        // "Nothing" is more than what is known.
        ExitCode::SUCCESS
    } else {
        print(&capture::render_text(&users))
    };
    match pipewire {
        None => printed,
        Some(error) => {
            eprintln!("tracewarden: {error}. Programs that go through it are not known");
            ExitCode::FAILURE
        }
    }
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

/// What is watched from the session of the user.
pub(crate) struct Session(Option<Follower>);

impl Session {
    /// Starts to watch, and says what cannot be.
    pub(crate) fn start() -> (Self, Vec<News>) {
        match follow_pipewire() {
            Ok(follower) => (Self(Some(follower)), Vec::new()),
            Err(reason) => (Self(None), vec![News::Deaf(reason)]),
        }
    }

    /// What was heard since the last call.
    pub(crate) fn heard(&self) -> Vec<Heard> {
        self.0.iter().flat_map(Follower::heard).collect()
    }
}

/// Watches the programs behind PipeWire, in this session (ADR 0023).
fn follow_pipewire() -> Result<Follower, String> {
    let judge = Judge::load(Path::new(capture::RULE), Path::new(capture::CONFIG))
        .map_err(|error| error.to_string())?;
    Follower::start(PathBuf::from(capture::PROGRAM), Finder::new(judge))
        .map_err(|error| error.to_string())
}
