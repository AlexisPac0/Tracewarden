//! The `tw-core` daemon: the sensor socket, the bus and the journal, wired together (ADR 0009).
//!
//! [`Daemon::start`] builds the bus, starts the [`Listener`] (which binds the socket, so a
//! second instance on the same socket fails here, before it touches the journal), then opens the
//! journal and starts the storage thread. Events that arrive in between wait in the storage
//! queue.
//!
//! [`Daemon::shutdown`] stops in the order that loses nothing: the listener closes every
//! connection and joins their threads, which drops the last handles on the bus; the storage
//! thread then drains its queue, syncs the journal a last time, and stops.

use std::io;
use std::num::NonZeroUsize;
use std::time::Instant;

use tw_schema::Timestamp;

use crate::EventBus;
use crate::config::CoreConfig;
use crate::journal::{Journal, JournalConfig, JournalError};
use crate::listener::{Listener, ListenerCounts, ListenerError};
use crate::status::{self, StatusSource};
use crate::storage::{self, StorageError, StorageHandle, StorageReport};

/// Events the storage thread can lag behind the bus before new ones are dropped and counted.
const STORAGE_QUEUE: NonZeroUsize = match NonZeroUsize::new(4096) {
    Some(capacity) => capacity,
    None => NonZeroUsize::MIN,
};

/// Why the daemon could not start.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DaemonError {
    /// The sensor socket could not be set up.
    #[error("sensor socket: {0}")]
    Listener(#[from] ListenerError),
    /// The journal could not be opened.
    #[error("journal: {0}")]
    Journal(#[from] JournalError),
    /// The storage thread could not be started.
    #[error("cannot start the storage thread: {0}")]
    Storage(io::Error),
}

/// The running daemon. Stop it with [`Daemon::shutdown`].
#[derive(Debug)]
pub struct Daemon {
    listener: Listener,
    storage: StorageHandle,
    status: StatusSource,
}

impl Daemon {
    /// Starts the listener, then the journal and its storage thread.
    ///
    /// # Errors
    ///
    /// Fails if the socket, the journal or the storage thread cannot be set up; whatever was
    /// already started is stopped first.
    pub fn start(config: &CoreConfig) -> Result<Self, DaemonError> {
        let started_at = Timestamp::now();
        let started = Instant::now();
        let mut builder = EventBus::builder();
        let storage_events = builder.subscribe("storage", STORAGE_QUEUE);
        let bus = builder.build();
        let bus_monitor = bus.monitor();
        let listener = Listener::start(&config.sensor.socket, config.sensor.allowed_uid, bus)?;

        let (journal, report) = match Journal::open(&config.journal.dir, JournalConfig::default()) {
            // Repairs are logged by `open` itself; status keeps their summary.
            Ok(opened) => opened,
            Err(error) => {
                listener.stop();
                return Err(error.into());
            }
        };
        let storage = match storage::spawn(storage_events, journal) {
            Ok(storage) => storage,
            Err(error) => {
                listener.stop();
                return Err(DaemonError::Storage(error));
            }
        };
        tracing::info!(journal = %config.journal.dir.display(), "journal open");
        let status = StatusSource {
            started_at,
            started,
            bus: bus_monitor,
            listener: listener.view(),
            journal: storage.journal_state(),
            last_open: status::last_open(&report),
        };
        Ok(Self {
            listener,
            storage,
            status,
        })
    }

    /// The daemon's state now: what `tracewarden status` shows.
    #[must_use]
    pub fn status(&self) -> tw_api::Status {
        self.status.status()
    }

    /// The listener's counters so far.
    #[must_use]
    pub fn listener_counts(&self) -> ListenerCounts {
        self.listener.counts()
    }

    /// Whether the storage thread has stopped on its own, which only an unwritable journal
    /// causes: the daemon must then shut down.
    #[must_use]
    pub fn storage_stopped(&self) -> bool {
        self.storage.is_finished()
    }

    /// Stops the listener, then lets the storage thread drain, sync and stop. Returns the
    /// listener's final counters and how storage ended.
    pub fn shutdown(self) -> (ListenerCounts, Result<StorageReport, StorageError>) {
        // Joins every connection thread: once this returns, nothing holds the bus.
        let counts = self.listener.stop();
        (counts, self.storage.join())
    }
}
