//! What happened lately, for interfaces that show more than the present (ADR 0026): the last alerts, and how many
//! events of each kind came in each 10 minutes.
//!
//! It is a convenience next to the journal, which has everything and which nobody changes unseen. The storage thread
//! writes it, as it is the one that knows what reached the journal.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tw_api::{Activity, AlertStatus, History};
use tw_schema::{Body, Event, KNOWN_START, Secret, Target, Timestamp, Trace};

use crate::keep;
use crate::status::fit;
use crate::story::Stories;

/// Most alerts kept.
const MAX_ALERTS: usize = 500;

/// Most slices kept: two days.
const MAX_SLICES: usize = 288;

/// Most bytes of alerts in an answer: with all the slices, it stays under what an answer may hold.
const MAX_ALERT_BYTES: usize = 24 * 1024;

/// How long an alert can wait to be on disk.
const ALERTS_EVERY: Duration = Duration::from_secs(2);

/// How long the activity can wait: losing a few minutes of it in a crash is no harm.
const ACTIVITY_EVERY: Duration = Duration::from_secs(300);

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
enum Format {
    #[default]
    #[serde(rename = "tw.history/1")]
    V1,
}

/// What the file holds. The latest alert first, the latest slice last.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Kept {
    format: Format,
    alerts: VecDeque<AlertStatus>,
    activity: VecDeque<Activity>,
}

/// The history, readable from any thread.
#[derive(Debug, Clone, Default)]
pub struct HistoryView(Arc<Mutex<Kept>>);

impl HistoryView {
    fn lock(&self) -> MutexGuard<'_, Kept> {
        // Each change is one push or one count: valid even if a writer panicked while holding the lock.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the local API answers.
    #[must_use]
    pub fn read(&self) -> History {
        let kept = self.lock();
        let alerts = fit(kept.alerts.iter().cloned(), MAX_ALERT_BYTES);
        History {
            alerts_more: (kept.alerts.len() - alerts.len()) as u64,
            alerts,
            activity: kept.activity.iter().copied().collect(),
        }
    }

    /// The alert `seq`, even if it is too old for an answer.
    #[must_use]
    pub fn alert(&self, seq: u64) -> Option<AlertStatus> {
        let kept = self.lock();
        kept.alerts.iter().find(|alert| alert.seq == seq).cloned()
    }
}

/// Keeps the history, in memory and in its file.
#[derive(Debug, Default)]
pub struct HistoryKeeper {
    kept: HistoryView,
    /// `None` to keep nothing on disk.
    file: Option<PathBuf>,
    /// Since when an alert waits to be on disk, and since when the activity does.
    alerts_since: Option<Instant>,
    activity_since: Option<Instant>,
    /// Whether the last write failed, so the failure is reported once.
    save_failed: bool,
    /// The stories of the alerts, in a file of their own.
    stories: Stories,
}

impl HistoryKeeper {
    /// The same, that names the stories of the alerts too.
    #[must_use]
    pub fn with(self, stories: Stories) -> Self {
        Self { stories, ..self }
    }

    /// Goes on from what `file` holds. A file that cannot be read is reported, and the history starts again.
    #[must_use]
    pub fn open(file: PathBuf) -> Self {
        let kept: Kept = keep::load(&file)
            .unwrap_or_else(|error| {
                tracing::error!(path = %file.display(), %error, "cannot read the history: it starts again");
                None
            })
            .unwrap_or_default();
        Self {
            kept: HistoryView(Arc::new(Mutex::new(kept))),
            file: Some(file),
            ..Self::default()
        }
    }

    /// A view kept up to date.
    #[must_use]
    pub fn view(&self) -> HistoryView {
        self.kept.clone()
    }

    /// Takes in an alert that reached the journal.
    pub(crate) fn add(&mut self, alert: AlertStatus) {
        if let Some(process) = &alert.process {
            self.stories.keep(alert.seq, process);
        }
        let mut kept = self.kept.lock();
        kept.alerts.truncate(MAX_ALERTS - 1);
        kept.alerts.push_front(alert);
        drop(kept);
        self.alerts_since.get_or_insert_with(Instant::now);
    }

    /// Counts an event that came at `now`.
    pub(crate) fn count(&mut self, event: &Event, now: Timestamp) {
        let Some(topic) = Topic::of(event) else {
            return;
        };
        let Some(from) = slice(now) else {
            return;
        };
        let mut kept = self.kept.lock();
        // The clock can go back: the slice is then another one than the last.
        let place = kept.activity.iter().rposition(|slice| slice.from == from);
        let place = place.unwrap_or_else(|| {
            let after = kept.activity.iter().rposition(|slice| slice.from < from);
            let place = after.map_or(0, |at| at + 1);
            kept.activity.insert(place, empty(from));
            place
        });
        if let Some(slice) = kept.activity.get_mut(place) {
            let count = topic.count(slice);
            *count = count.saturating_add(1);
        }
        while kept.activity.len() > MAX_SLICES {
            kept.activity.pop_front();
        }
        drop(kept);
        self.activity_since.get_or_insert_with(Instant::now);
    }

    /// Writes the file if something waited long enough.
    pub(crate) fn save_if_due(&mut self) {
        let is_due = |since: Option<Instant>, every| since.is_some_and(|at| at.elapsed() >= every);
        if is_due(self.alerts_since, ALERTS_EVERY) || is_due(self.activity_since, ACTIVITY_EVERY) {
            self.save_history();
        }
        self.stories.save_if_due();
    }

    /// Writes the files if anything waits.
    pub(crate) fn save(&mut self) {
        self.save_history();
        self.stories.save();
    }

    fn save_history(&mut self) {
        let waits = self.alerts_since.is_some() || self.activity_since.is_some();
        let Some(file) = self.file.as_ref().filter(|_| waits) else {
            return;
        };
        let saved = keep::save(file, &*self.kept.lock());
        // Tried again with the next change, not at each turn.
        (self.alerts_since, self.activity_since) = (None, None);
        if let Err(error) = &saved {
            if !self.save_failed {
                tracing::error!(path = %file.display(), %error, "cannot write the history: a restart loses it");
            }
        }
        self.save_failed = saved.is_err();
    }
}

/// The start of the slice that holds `time`.
fn slice(time: Timestamp) -> Option<Timestamp> {
    let length = i128::from(Activity::SECONDS) * 1_000_000_000;
    let nanos = time.as_unix_nanos();
    Timestamp::from_unix_nanos(nanos - nanos.rem_euclid(length)).ok()
}

fn empty(from: Timestamp) -> Activity {
    Activity {
        from,
        logins: 0,
        programs: 0,
        files: 0,
        network: 0,
        devices: 0,
    }
}

/// What an event is about, in words that a person has for it.
#[derive(Debug, Clone, Copy)]
enum Topic {
    Logins,
    Programs,
    Files,
    Network,
    Devices,
}

impl Topic {
    /// `None` for what says nothing by itself: a heartbeat, a record of a log.
    fn of(event: &Event) -> Option<Self> {
        if event.action.as_str() == KNOWN_START {
            return None;
        }
        match &event.body {
            Body::Act { target, .. } => match target {
                Target::Authentication(_) => Some(Self::Logins),
                Target::Port(_) | Target::Connection(_) | Target::Control(_) => Some(Self::Network),
                Target::Process(_) | Target::Skill(_) | Target::Package(_) => Some(Self::Programs),
                Target::File(file) if file.scrambled => Some(Self::Files),
                Target::File(file) => match file.secret {
                    Some(Secret::Camera | Secret::Microphone) => Some(Self::Devices),
                    _ => Some(Self::Programs),
                },
                _ => None,
            },
            Body::FileChange(file) if file.privilege.is_some() => Some(Self::Programs),
            Body::FileChange(_) => Some(Self::Files),
            Body::WebRequest(_) => Some(Self::Network),
            Body::Device(_) => Some(Self::Devices),
            Body::System(change) => match change.what {
                Trace::FirewallOff
                | Trace::FirewallWeakened
                | Trace::CertificateTrusted
                | Trace::ProxySet
                | Trace::SiteDiverted
                | Trace::DnsSet => Some(Self::Network),
                _ => Some(Self::Programs),
            },
            Body::Extension(_) => Some(Self::Programs),
            _ => None,
        }
    }

    fn count(self, slice: &mut Activity) -> &mut u32 {
        match self {
            Self::Logins => &mut slice.logins,
            Self::Programs => &mut slice.programs,
            Self::Files => &mut slice.files,
            Self::Network => &mut slice.network,
            Self::Devices => &mut slice.devices,
        }
    }
}

#[cfg(test)]
mod tests;
