//! Having the process of an alert stopped, because its owner asked for it (TW-RSP-010, ADR 0061).
//!
//! The request comes from the local API, on a thread of its own, and waits for the answer of `tw-act` there: the engine never waits. The engine takes what was done
//! at its next turn, for the journal and for status.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tw_api::{ProcessStatus, StoppedStatus};
use tw_schema::act::{AnswerNamed, AskNamed, Request};
use tw_schema::alert::FeatureId;

use crate::actor::ActorLink;
use crate::history::HistoryView;

/// Longest wait for `tw-act`: PowerShell can take seconds to start, and lists the processes twice.
const PATIENCE: Duration = Duration::from_secs(25);

/// Most answers that wait for the engine, which takes them each second.
const MAX_NEWS: usize = 64;

/// The way to have a program stopped. Clones share it.
#[derive(Debug, Clone, Default)]
pub struct Stopper {
    link: ActorLink,
    shared: Arc<Shared>,
}

#[derive(Debug, Default)]
struct Shared {
    known: Mutex<Known>,
    answered: Condvar,
}

#[derive(Debug, Default)]
struct Known {
    next_id: u64,
    /// Those that `tw-act` did not answer yet.
    waiting: HashMap<u64, About>,
    answers: HashMap<u64, AnswerNamed>,
    news: Vec<Named>,
}

/// What a request is about.
#[derive(Debug, Clone)]
pub(crate) struct About {
    /// The number of the alert, and its rule.
    pub(crate) alert: u64,
    pub(crate) by: FeatureId,
    pub(crate) pid: u32,
    /// Whether whoever asked still waits.
    is_awaited: bool,
}

/// What was done about one.
#[derive(Debug, Clone)]
pub(crate) struct Named {
    pub(crate) about: About,
    pub(crate) answer: AnswerNamed,
}

impl Stopper {
    /// With `link` as the way to `tw-act`.
    pub(crate) fn new(link: ActorLink) -> Self {
        Self {
            link,
            shared: Arc::default(),
        }
    }

    /// Has `process` stopped, that the alert `alert` of the rule `by` is about, for the user `asker` if it is known. Says what was done.
    pub(crate) fn stop(
        &self,
        alert: u64,
        by: FeatureId,
        process: &ProcessStatus,
        asker: Option<u32>,
    ) -> StoppedStatus {
        let mut known = self.lock();
        let id = known.next_id;
        known.next_id += 1;
        let request = Request::Named(AskNamed {
            id,
            pid: process.pid,
            seen: process.seen,
            asker,
        });
        if !self.link.ask(&request) {
            tracing::error!(alert, "asked to stop a program, and tw-act is not there");
            return nothing("no_actor", process);
        }
        let about = About {
            alert,
            by,
            pid: process.pid,
            is_awaited: true,
        };
        known.waiting.insert(id, about);
        let is_waiting = |known: &mut Known| known.waiting.contains_key(&id);
        let (mut known, _) = self
            .shared
            .answered
            .wait_timeout_while(known, PATIENCE, is_waiting)
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(about) = known.waiting.get_mut(&id) {
            // It may still come: the journal wants it.
            about.is_awaited = false;
            return nothing("failed", process);
        }
        match known.answers.remove(&id) {
            Some(answer) => StoppedStatus {
                state: answer.outcome.as_str().to_owned(),
                pid: process.pid,
                program: answer
                    .process
                    .map(|process| process.exe)
                    .or_else(|| process.program.clone()),
                others: answer.others,
                left: answer.left,
                closed: answer.closed,
                shut_out: answer.shut_out,
            },
            // It left meanwhile.
            None => nothing("no_actor", process),
        }
    }

    /// Takes in what `tw-act` says.
    pub(crate) fn answered(&self, answer: AnswerNamed) {
        let mut known = self.lock();
        let Some(about) = known.waiting.remove(&answer.id) else {
            tracing::warn!("tw-act answered what was not asked");
            return;
        };
        if about.is_awaited {
            known.answers.insert(answer.id, answer.clone());
        }
        if known.news.len() < MAX_NEWS {
            known.news.push(Named { about, answer });
        }
        self.shared.answered.notify_all();
    }

    /// `tw-act` left: whoever waits for an answer will not have it.
    pub(crate) fn left(&self) {
        self.lock().waiting.clear();
        self.shared.answered.notify_all();
    }

    /// What was done since the last call. For the engine, at each turn.
    pub(crate) fn news(&self) -> Vec<Named> {
        std::mem::take(&mut self.lock().news)
    }

    fn lock(&self) -> MutexGuard<'_, Known> {
        // Each change of it is whole, even if a thread panicked while holding the lock.
        self.shared
            .known
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// Nothing was done, for this reason.
fn nothing(state: &str, process: &ProcessStatus) -> StoppedStatus {
    StoppedStatus {
        state: state.to_owned(),
        pid: process.pid,
        program: process.program.clone(),
        ..StoppedStatus::default()
    }
}

/// Has the process stopped that the alert `alert` of `history` is about, for the user `asker` if it is known. Waits for `tw-act`.
#[must_use]
pub fn stop(
    stopper: &Stopper,
    history: &HistoryView,
    alert: u64,
    asker: Option<u32>,
) -> StoppedStatus {
    let only = |state: &str| StoppedStatus {
        state: state.to_owned(),
        ..StoppedStatus::default()
    };
    let Some(found) = history.alert(alert) else {
        return only("no_alert");
    };
    match (found.process, FeatureId::new(&found.feature)) {
        (Some(process), Ok(by)) => stopper.stop(alert, by, &process, asker),
        _ => only("no_process"),
    }
}

#[cfg(test)]
mod tests;
