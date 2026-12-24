//! The programs that Windows says are filming or listening.

use crate::capture::{Follower, Judge};
use crate::watch::News;

/// What is watched.
pub(super) struct Session(Option<Follower>);

impl Session {
    /// Starts to watch, and says what cannot be.
    pub(super) fn start() -> (Self, Vec<News>) {
        match Judge::installed() {
            Ok(judge) => (Self(Some(Follower::new(judge))), Vec::new()),
            Err(error) => (Self(None), vec![News::Deaf(error.to_string())]),
        }
    }

    /// What was heard since the last call.
    pub(super) fn heard(&mut self) -> Vec<News> {
        let heard = self.0.iter_mut().flat_map(Follower::heard);
        heard.map(News::from).collect()
    }
}
