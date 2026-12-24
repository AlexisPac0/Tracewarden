//! The programs behind PipeWire.

use std::path::PathBuf;

use crate::capture::follow::Follower;
use crate::capture::{self, Finder, Judge};
use crate::watch::News;

/// What is watched.
pub(super) struct Session(Option<Follower>);

impl Session {
    /// Starts to watch, and says what cannot be.
    pub(super) fn start() -> (Self, Vec<News>) {
        match follow_pipewire() {
            Ok(follower) => (Self(Some(follower)), Vec::new()),
            Err(reason) => (Self(None), vec![News::Deaf(reason)]),
        }
    }

    /// What was heard since the last call.
    pub(super) fn heard(&mut self) -> Vec<News> {
        let heard = self.0.iter().flat_map(Follower::heard);
        heard.map(News::from).collect()
    }
}

fn follow_pipewire() -> Result<Follower, String> {
    let judge = Judge::installed().map_err(|error| error.to_string())?;
    Follower::start(PathBuf::from(capture::PROGRAM), Finder::new(judge))
        .map_err(|error| error.to_string())
}
