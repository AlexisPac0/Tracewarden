//! Whether the network of this machine is cut, and the way to cut it (TW-RSP-008, ADR 0051).
//!
//! `tw-act` is the only one that knows: it is asked when it connects, then from time to time as long as the network is cut, since an administrator gives it back
//! without us. A request to cut it comes from the local API, on a thread of its own, and waits for the answer there: the engine never waits.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tw_api::NetworkStatus;
use tw_schema::Timestamp;
use tw_schema::act::{AnswerNetwork, AskNetwork, Network, Request};
use tw_schema::alert::NetworkChange;

use crate::actor::ActorLink;

/// Time between two looks while it is cut.
const LOOK_EVERY: Duration = Duration::from_secs(1);

/// Longest wait for `tw-act`: PowerShell can take seconds to start on a machine that is busy.
pub(crate) const PATIENCE: Duration = Duration::from_secs(10);

/// Most changes that wait for the engine, which takes them each second.
const MAX_NEWS: usize = 64;

/// What is known of the network, and the way to `tw-act`. Clones share it.
#[derive(Debug, Clone, Default)]
pub struct NetworkWatch {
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
    /// The last answer; `None` before the first one, or when `tw-act` left.
    network: Option<Network>,
    /// Since when it is cut, and who asked for it, if it was asked to us.
    since: Option<Timestamp>,
    by: Option<u32>,
    next_id: u64,
    /// The last request that was answered, and those to cut it that were not yet, with who asked.
    answered: Option<u64>,
    asked: Vec<(u64, Option<u32>)>,
    /// When it was looked at last.
    looked: Option<Instant>,
    news: Vec<NetworkChange>,
}

impl NetworkWatch {
    /// With `link` as the way to `tw-act`.
    pub(crate) fn new(link: ActorLink) -> Self {
        Self {
            link,
            shared: Arc::default(),
        }
    }

    /// Cuts the network, for the user `uid` if it is known, and says how it is then.
    pub(crate) fn cut(&self, uid: Option<u32>) -> Network {
        let mut known = self.lock();
        if known.network == Some(Network::Cut) {
            return Network::Cut;
        }
        let id = known.next_id;
        known.next_id += 1;
        known.asked.push((id, uid));
        if !self
            .link
            .ask(&Request::Network(AskNetwork { id, cut: true }))
        {
            known.asked.retain(|(asked, _)| *asked != id);
            tracing::error!("asked to cut the network, and tw-act is not there");
            return Network::Failed;
        }
        let is_waiting = |known: &mut Known| known.answered.is_none_or(|last| last < id);
        let (mut known, waited) = self
            .shared
            .answered
            .wait_timeout_while(known, PATIENCE, is_waiting)
            .unwrap_or_else(PoisonError::into_inner);
        known.asked.retain(|(asked, _)| *asked != id);
        if waited.timed_out() {
            return Network::Failed;
        }
        known.network.unwrap_or(Network::Failed)
    }

    /// Asks how it is, once `tw-act` is there.
    pub(crate) fn look(&self) {
        self.ask_to_look(&mut self.lock());
    }

    /// Asks again if it is cut and some time went by, and gives what changed since the last call. For the engine, at each turn.
    pub(crate) fn news(&self, now: Instant) -> Vec<NetworkChange> {
        let mut known = self.lock();
        let is_old = known
            .looked
            .is_none_or(|last| now.saturating_duration_since(last) >= LOOK_EVERY);
        if known.network == Some(Network::Cut) && is_old {
            self.ask_to_look(&mut known);
        }
        std::mem::take(&mut known.news)
    }

    fn ask_to_look(&self, known: &mut Known) {
        let id = known.next_id;
        known.next_id += 1;
        known.looked = Some(Instant::now());
        // If it is not there, it says so when it comes.
        let _ = self
            .link
            .ask(&Request::Network(AskNetwork { id, cut: false }));
    }

    /// Takes in what `tw-act` says.
    pub(crate) fn answered(&self, answer: AnswerNetwork, now: Timestamp) {
        let mut known = self.lock();
        let before = known.network.replace(answer.network);
        let asked = known.asked.iter().find(|(id, _)| *id == answer.id).copied();
        known.answered = Some(answer.id);
        match (before, answer.network) {
            (Some(Network::Cut), Network::Open) => {
                known.since = None;
                known.by = None;
                known.tell(NetworkChange {
                    cut: false,
                    uid: None,
                });
            }
            (Some(Network::Cut), _) => {}
            (_, Network::Cut) => {
                known.since = Some(now);
                known.by = asked.and_then(|(_, uid)| uid);
                // Without one, it was cut before we started, and told then.
                if asked.is_some() {
                    let uid = known.by;
                    known.tell(NetworkChange { cut: true, uid });
                }
            }
            _ => {}
        }
        self.shared.answered.notify_all();
    }

    /// `tw-act` left: nothing more is known, but that it was cut.
    pub(crate) fn left(&self) {
        let mut known = self.lock();
        if known.network != Some(Network::Cut) {
            known.network = None;
        }
        // Whoever waits for an answer will not have it.
        known.answered = Some(known.next_id);
        self.shared.answered.notify_all();
    }

    /// What status shows.
    pub(crate) fn status(&self) -> NetworkStatus {
        let known = self.lock();
        NetworkStatus {
            state: state(known.network).to_owned(),
            since: known.since,
            uid: known.by,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Known> {
        // Each change of it is whole, even if a thread panicked while holding the lock.
        self.shared
            .known
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl Known {
    fn tell(&mut self, change: NetworkChange) {
        if self.news.len() < MAX_NEWS {
            self.news.push(change);
        }
    }
}

/// Its name in the local API.
pub(crate) fn state(network: Option<Network>) -> &'static str {
    match network {
        Some(Network::Open) => "open",
        Some(Network::Cut) => "cut",
        Some(Network::NoFirewall) => "no_firewall",
        Some(Network::Failed) => "failed",
        None => "unknown",
    }
}

#[cfg(test)]
mod tests;
