//! The storage subscriber: a thread that writes every event of the bus to the journal.
//!
//! It owns the [`Journal`] and its [`Subscriber`]. Between events it syncs and prunes when due,
//! so a quiet period neither leaves records unsynced nor delays retention. It stops once the
//! bus is closed and its queue drained, after a final sync.

use std::io;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use tw_schema::Event;

use crate::bus::{Recv, Subscriber};
use crate::journal::{Journal, JournalError};

/// Longest wait for an event before checking the fsync and retention timers.
const MAX_TICK: Duration = Duration::from_secs(1);

/// Shortest wait, so a tiny fsync delay does not turn the loop into a busy wait.
const MIN_TICK: Duration = Duration::from_millis(10);

/// What the storage thread did, returned when it stops.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StorageReport {
    /// Events written to the journal.
    pub written: u64,
    /// Events that could not be written (each failure is logged).
    pub failed: u64,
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

/// Handle on the running storage thread.
#[derive(Debug)]
pub struct StorageHandle {
    thread: JoinHandle<Result<StorageReport, StorageError>>,
}

impl StorageHandle {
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

/// Starts the storage thread.
///
/// # Errors
///
/// Fails if the thread cannot be created.
pub fn spawn(subscriber: Subscriber<Event>, journal: Journal) -> io::Result<StorageHandle> {
    let thread = thread::Builder::new()
        .name("tw-storage".to_owned())
        .spawn(move || run(&subscriber, journal))?;
    Ok(StorageHandle { thread })
}

fn run(
    subscriber: &Subscriber<Event>,
    mut journal: Journal,
) -> Result<StorageReport, StorageError> {
    let tick = (journal.config().fsync.max_delay / 2).clamp(MIN_TICK, MAX_TICK);
    let mut report = StorageReport::default();
    loop {
        match subscriber.recv_timeout(tick) {
            Recv::Message(event) => match journal.append(&event) {
                Ok(_) => report.written += 1,
                // Every later write would fail too: stop and say so.
                Err(JournalError::Poisoned) => return Err(JournalError::Poisoned.into()),
                Err(error) => {
                    report.failed += 1;
                    // Logged on the 1st, 2nd, 4th, 8th... failure: visible, but a full disk
                    // does not flood the log with one line per event.
                    if report.failed.is_power_of_two() {
                        tracing::error!(
                            %error,
                            failed = report.failed,
                            "journal: an event could not be written"
                        );
                    }
                }
            },
            Recv::Timeout => {}
            Recv::Closed => break,
        }
        // Fail closed: records may be lost, and the journal refuses further writes.
        if let Err(error) = journal.sync_if_due() {
            tracing::error!(%error, "journal: sync failed, stopping the storage thread");
            return Err(error.into());
        }
        if let Err(error) = journal.prune_if_due() {
            tracing::warn!(%error, "journal: pruning failed");
        }
    }
    journal.close()?;
    Ok(report)
}
