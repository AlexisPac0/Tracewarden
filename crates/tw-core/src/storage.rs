//! The storage subscriber: a thread that writes every event of the bus, and every alert of the
//! engine, to the journal.
//!
//! It owns the [`Journal`], its [`Subscriber`] and the receiving end of the alert channel.
//! Alerts waiting in the channel are written before the next event, at most
//! [`ALERTS_PER_EVENT`] at a time, so an alert reaches the journal within one tick of being
//! raised and a flood of alerts never holds events back. An alert the journal cannot take is kept
//! and tried again (ADR 0013). Between events it syncs and prunes when due, so a quiet period
//! neither leaves records unsynced nor delays retention. Once the bus is closed and its queue
//! drained, it waits for the engine's last alerts (the engine drops its end of the channel when
//! it stops), tries those still waiting a last time, syncs and stops.
//!
//! The journal's head and segment count are shown to other threads through a
//! [`JournalStateView`], updated after every write and prune, for status (TW-UI-001).

mod delivery;

use std::io;
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tw_api::AlertsStatus;
use tw_schema::alert::Alert;
use tw_schema::{Event, Hostname, Timestamp};

use crate::bus::{Recv, Subscriber};
use crate::history::HistoryKeeper;
use crate::journal::{Anchor, Journal, JournalError};
use delivery::{Delivered, Delivery};

/// Longest wait for an event before checking the fsync and retention timers.
const MAX_TICK: Duration = Duration::from_secs(1);

/// Shortest wait, so a tiny fsync delay does not turn the loop into a busy wait.
const MIN_TICK: Duration = Duration::from_millis(10);

/// Alerts written before the next event. A flood of alerts slows the engine down (it waits on
/// the channel, its queue fills, and the events it misses are reported) but never stops events
/// from reaching the journal.
pub const ALERTS_PER_EVENT: usize = 64;

/// What the storage thread did, returned when it stops.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StorageReport {
    /// Events written to the journal.
    pub written: u64,
    /// Events that could not be written (each failure is logged).
    pub failed: u64,
    /// Alerts written to the journal, those about lost alerts included.
    pub alerts_written: u64,
    /// Alerts lost: the journal did not take them in time. Each is still in its log line.
    pub alerts_lost: u64,
}

/// Why the storage thread stopped with an error.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StorageError {
    /// The journal refuses further writes, or a sync failed.
    #[error("journal: {0}")]
    Journal(#[from] JournalError),
    /// The thread panicked.
    #[error("the storage thread panicked")]
    Panicked,
}

/// The journal as the storage thread last left it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct JournalState {
    /// The last record written, if any.
    pub head: Option<Anchor>,
    /// Number of segment files.
    pub segments: usize,
}

impl JournalState {
    fn of(journal: &Journal) -> Self {
        Self {
            head: journal.head(),
            segments: journal.segments(),
        }
    }
}

/// A view of the [`JournalState`], readable from any thread while storage runs.
#[derive(Debug, Clone, Default)]
pub struct JournalStateView(Arc<Mutex<JournalState>>);

impl JournalStateView {
    /// The latest state.
    #[must_use]
    pub fn read(&self) -> JournalState {
        // The state is a plain copy, valid even if a writer panicked while holding the lock.
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn update(&self, journal: &Journal) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = JournalState::of(journal);
    }
}

/// The alerts as the storage thread last left them, readable from any thread, for status.
#[derive(Debug, Clone, Default)]
pub struct AlertsView(Arc<Mutex<AlertsStatus>>);

impl AlertsView {
    /// The latest state.
    #[must_use]
    pub fn read(&self) -> AlertsStatus {
        // Replaced as a whole, so valid even if a writer panicked while holding the lock.
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[cfg(test)]
    pub(crate) fn showing(alerts: AlertsStatus) -> Self {
        Self(Arc::new(Mutex::new(alerts)))
    }

    fn show(&self, alerts: AlertsStatus) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = alerts;
    }
}

/// Handle on the running storage thread.
#[derive(Debug)]
pub struct StorageHandle {
    thread: JoinHandle<Result<StorageReport, StorageError>>,
    state: JournalStateView,
    alerts: AlertsView,
}

impl StorageHandle {
    /// A view of the alerts written, waiting and lost, kept up to date by the thread.
    #[must_use]
    pub fn alerts(&self) -> AlertsView {
        self.alerts.clone()
    }

    /// A view of the journal's head and segment count, kept up to date by the thread.
    #[must_use]
    pub fn journal_state(&self) -> JournalStateView {
        self.state.clone()
    }

    /// Whether the thread has stopped.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.thread.is_finished()
    }

    /// Waits for the thread to stop: drop every bus handle first, or this waits forever.
    ///
    /// # Errors
    ///
    /// Fails if the journal became unwritable or the thread panicked.
    pub fn join(self) -> Result<StorageReport, StorageError> {
        self.thread.join().map_err(|_| StorageError::Panicked)?
    }
}

/// Starts the storage thread, which writes the events of `subscriber` and the alerts of
/// `alerts` to `journal`, and what `history` keeps of them; its own alerts name `host`.
///
/// # Errors
///
/// Fails if the thread cannot be created.
pub fn spawn(
    subscriber: Subscriber<Event>,
    journal: Journal,
    alerts: Receiver<Alert>,
    host: Hostname,
    history: HistoryKeeper,
) -> io::Result<StorageHandle> {
    let state = JournalStateView(Arc::new(Mutex::new(JournalState::of(&journal))));
    let view = AlertsView::default();
    let shown = Shown {
        journal: state.clone(),
        alerts: view.clone(),
        counts: Delivered::default(),
        history,
    };
    let thread = thread::Builder::new()
        .name("tw-storage".to_owned())
        .spawn(move || run(&subscriber, &alerts, journal, host, shown))?;
    Ok(StorageHandle {
        thread,
        state,
        alerts: view,
    })
}

/// What the thread shows to others.
struct Shown {
    journal: JournalStateView,
    alerts: AlertsView,
    /// The alert counts last shown.
    counts: Delivered,
    history: HistoryKeeper,
}

impl Shown {
    fn update(&mut self, journal: &Journal, delivery: &mut Delivery) {
        for alert in delivery.take_fresh() {
            self.history.add(alert);
        }
        self.journal.update(journal);
        // The list of alerts is copied only when it changed.
        if self.counts != delivery.counts() {
            self.counts = delivery.counts();
            self.alerts.show(delivery.status());
        }
    }
}

fn run(
    subscriber: &Subscriber<Event>,
    alerts: &Receiver<Alert>,
    mut journal: Journal,
    host: Hostname,
    mut shown: Shown,
) -> Result<StorageReport, StorageError> {
    let mut delivery = Delivery::new(host);
    let result = write_all(subscriber, alerts, &mut journal, &mut delivery, &mut shown);
    shown.history.save();
    let Ok(mut report) = result else {
        // Nothing is written any more: say how many alerts are in the log only.
        delivery.abandon(alerts.try_iter().count(), "the storage thread stopped");
        return result;
    };
    journal.close()?;
    let delivered = delivery.counts();
    report.alerts_written = delivered.written;
    report.alerts_lost = delivered.lost;
    Ok(report)
}

/// Writes until the bus is closed and every alert was handed over.
fn write_all(
    subscriber: &Subscriber<Event>,
    alerts: &Receiver<Alert>,
    journal: &mut Journal,
    delivery: &mut Delivery,
    shown: &mut Shown,
) -> Result<StorageReport, StorageError> {
    let tick = (journal.config().fsync.max_delay / 2).clamp(MIN_TICK, MAX_TICK);
    let mut report = StorageReport::default();
    loop {
        // A batch at most, then back to events.
        for alert in alerts.try_iter().take(ALERTS_PER_EVENT) {
            delivery.deliver(journal, &alert, Instant::now())?;
        }
        delivery.retry_if_due(journal, Instant::now())?;
        shown.update(journal, delivery);
        shown.history.save_if_due();
        match subscriber.recv_timeout(tick) {
            Recv::Message(event) => {
                let written = journal.append(&event);
                if counted(written, &mut report)? {
                    shown.history.count(&event, Timestamp::now());
                    shown.update(journal, delivery);
                }
            }
            Recv::Timeout => {}
            Recv::Closed => break,
        }
        // Fail closed: records may be lost, and the journal refuses further writes.
        if let Err(error) = journal.sync_if_due() {
            tracing::error!(%error, "journal: sync failed, stopping the storage thread");
            return Err(error.into());
        }
        match journal.prune_if_due() {
            Ok(Some(_)) => shown.update(journal, delivery),
            Ok(None) => {}
            Err(error) => tracing::warn!(%error, "journal: pruning failed"),
        }
    }
    // The bus is closed, so the engine is finishing its queue: take its last alerts.
    for alert in alerts {
        delivery.deliver(journal, &alert, Instant::now())?;
    }
    delivery.finish(journal, Instant::now())?;
    shown.update(journal, delivery);
    Ok(report)
}

/// Counts the write of an event; returns whether it was written.
///
/// # Errors
///
/// Fails when the journal refuses every later write, which stops the thread.
fn counted(
    result: Result<u64, JournalError>,
    report: &mut StorageReport,
) -> Result<bool, StorageError> {
    match result {
        Ok(_) => {
            report.written += 1;
            Ok(true)
        }
        // Every later write would fail too: stop and say so.
        Err(JournalError::Poisoned) => Err(JournalError::Poisoned.into()),
        Err(error) => {
            report.failed += 1;
            // Logged on the 1st, 2nd, 4th, 8th... failure: visible, but a full disk does not
            // flood the log with one line per event.
            if report.failed.is_power_of_two() {
                tracing::error!(
                    %error,
                    failed = report.failed,
                    "journal: an event could not be written"
                );
            }
            Ok(false)
        }
    }
}
