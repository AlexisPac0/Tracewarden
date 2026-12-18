//! The `tw-core` daemon: the sensor socket, the bus and the journal, wired together (ADR 0009).
//!
//! [`Daemon::start`] builds the bus, starts the [`Listener`] (which binds the socket, so a
//! second instance on the same socket fails here, before it touches the journal), then opens the
//! journal and starts the storage thread. Events that arrive in between wait in the storage
//! queue.
//!
//! The local API (ADR 0010) starts last. If it cannot, `tw-core` runs without it: an
//! installation mistake on a read-only status socket must never switch off detection and the
//! journal. The reason is logged at error level and written next to the API socket, where
//! `tracewarden status` finds it.
//!
//! [`Daemon::shutdown`] stops in the order that loses nothing: the listener closes every
//! connection and joins their threads, which drops the last handles on the bus; the storage
//! thread then drains its queue, syncs the journal a last time, and stops.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::num::NonZeroUsize;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use tw_schema::Timestamp;

use crate::EventBus;
use crate::api::ApiServer;
use crate::config::CoreConfig;
use crate::journal::{Journal, JournalConfig, JournalError};
use crate::listener::{Listener, ListenerCounts, ListenerError};
use crate::socket::check_directory;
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
    /// `None` when the API could not start.
    api: Option<ApiServer>,
    /// The reason file this daemon wrote, removed at shutdown.
    disabled_marker: Option<PathBuf>,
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
        // No engine yet: its end of the alert channel is gone from the start.
        let (_, alerts) = std::sync::mpsc::sync_channel(1);
        let storage = match storage::spawn(storage_events, journal, alerts) {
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
        let source = status.clone();
        let marker = tw_api::disabled_marker(&config.api.socket);
        let (api, disabled_marker) =
            match ApiServer::start_for_group(&config.api.socket, &config.api.group, move || {
                source.status()
            }) {
                Ok(api) => {
                    remove_marker(&marker);
                    (Some(api), None)
                }
                Err(error) => {
                    tracing::error!(
                        %error,
                        socket = %config.api.socket.display(),
                        "local API disabled: tw-core runs without it"
                    );
                    let written = write_marker(&marker, &error.to_string());
                    (None, written.then_some(marker))
                }
            };
        Ok(Self {
            listener,
            storage,
            status,
            api,
            disabled_marker,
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
        if let Some(api) = self.api {
            api.stop();
        }
        if let Some(marker) = &self.disabled_marker {
            remove_marker(marker);
        }
        // Joins every connection thread: once this returns, nothing holds the bus.
        let counts = self.listener.stop();
        (counts, self.storage.join())
    }
}

/// Records why the API is disabled at `marker`, for `tracewarden status`. Only in a directory
/// that is ours and private: elsewhere a planted link could redirect the write. Returns whether
/// the file was written.
fn write_marker(marker: &Path, reason: &str) -> bool {
    let safe = marker
        .parent()
        .is_some_and(|dir| check_directory(dir).is_ok());
    if !safe {
        tracing::warn!(
            path = %marker.display(),
            "cannot record why the local API is disabled: its directory is missing or not private"
        );
        return false;
    }
    let mut end = reason.len().min(tw_api::MAX_DISABLED_REASON_BYTES);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    // A leftover file is replaced; `create_new` never follows a link planted in its place.
    remove_marker(marker);
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(marker)
        .and_then(|mut file| file.write_all(&reason.as_bytes()[..end]));
    if let Err(error) = written {
        tracing::warn!(path = %marker.display(), %error, "cannot record why the local API is disabled");
        return false;
    }
    true
}

/// Removes the reason file, if any.
fn remove_marker(marker: &Path) {
    match fs::remove_file(marker) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            tracing::warn!(path = %marker.display(), %error, "cannot remove the API reason file")
        }
    }
}
