//! The `tw-core` daemon: the sensor socket, the bus, the engine and the journal, wired together
//! (ADR 0009, ADR 0013).
//!
//! [`Daemon::start`] loads the rules, builds the bus, starts the [`Listener`] (which binds the
//! socket, so a second instance on the same socket fails here, before it touches the journal),
//! then opens the journal and starts the storage thread, then the engine thread, which hands
//! its alerts to storage. Events that arrive in between wait in the subscribers' queues.
//!
//! The reader of USB devices (ADR 0020) starts next, and publishes on the same bus. If its thread
//! cannot start, `tw-core` runs without it, and says so in its log.
//!
//! The socket of `tw-act` (ADR 0030) is set up before the engine, which asks it to pause processes. If it cannot be, `tw-core` runs
//! without it, and says so: it can still warn.
//!
//! The local API (ADR 0010) starts last. If it cannot, `tw-core` runs without it: an
//! installation mistake on a read-only status socket must never switch off detection and the
//! journal. The reason is logged at error level and written next to the API socket, where
//! `tracewarden status` finds it.
//!
//! [`Daemon::shutdown`] stops in the order that loses nothing: the reader of devices ends, the listener closes every
//! connection and joins their threads, which drops the last handles on the bus; the engine then
//! drains its queue, raises its last alerts and stops; the storage thread drains its queue and
//! the engine's last alerts, syncs the journal a last time, and stops.

use std::fs;
use std::io;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Instant;

use tw_api::{Request, Response};
use tw_os::held::Held;
use tw_schema::alert::{JournalRestarted, Sha256};
use tw_schema::{Hostname, Timestamp, ValidationError};

use crate::EventBus;
use crate::actor::ActorSocket;
use crate::api::ApiServer;
use crate::bans::Bans;
use crate::config::CoreConfig;
use crate::devices::{Devices, DevicesView};
use crate::engine::{self, EngineHandle, EngineSetup};
use crate::extensions;
use crate::history::HistoryKeeper;
use crate::journal::{Journal, JournalConfig, JournalError, Tampering};
use crate::listener::{Listener, ListenerCounts, ListenerError, Memories};
use crate::pauses::{Choice, Pauses};
use crate::rules;
use crate::skills;
use crate::socket::check_directory;
use crate::status::{self, ProfileView, Refused, StatusSource};
use crate::storage::{self, StorageError, StorageHandle, StorageReport};
use crate::story::Stories;
use crate::{named, network};

/// Events the storage thread can lag behind the bus before new ones are dropped and counted.
const STORAGE_QUEUE: NonZeroUsize = match NonZeroUsize::new(4096) {
    Some(capacity) => capacity,
    None => NonZeroUsize::MIN,
};

/// Events the engine can lag behind the bus before new ones are dropped, counted and reported
/// (TW-SELF-008).
const ENGINE_QUEUE: NonZeroUsize = match NonZeroUsize::new(4096) {
    Some(capacity) => capacity,
    None => NonZeroUsize::MIN,
};

/// Alerts the engine can hand over before it waits for storage.
const ALERT_QUEUE: usize = 1024;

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
    /// The host name alerts carry could not be set.
    #[error("host name: {0}")]
    Hostname(ValidationError),
    /// The engine thread could not be started.
    #[error("cannot start the engine thread: {0}")]
    Engine(io::Error),
}

/// The running daemon. Stop it with [`Daemon::shutdown`].
#[derive(Debug)]
pub struct Daemon {
    listener: Listener,
    /// `None` when it is off, or could not start.
    devices: Option<Devices>,
    engine: EngineHandle,
    /// `None` when its socket could not be set up.
    actor: Option<ActorSocket>,
    storage: StorageHandle,
    status: StatusSource,
    /// `None` when the API could not start.
    api: Option<ApiServer>,
    /// The reason file this daemon wrote, removed at shutdown.
    disabled_marker: Option<Marker>,
}

impl Daemon {
    /// Loads the rules, starts the listener, then the journal and its storage thread, then the
    /// engine.
    ///
    /// # Errors
    ///
    /// Fails if the socket, the journal, the storage thread or the engine thread cannot be set
    /// up; whatever was already started is stopped first. Rules that cannot be loaded never stop
    /// the start: the engine reports them (TW-SELF-009).
    pub fn start(config: &CoreConfig) -> Result<Self, DaemonError> {
        let started_at = Timestamp::now();
        let started = Instant::now();
        let host = hostname().map_err(DaemonError::Hostname)?;
        let mut rules = rules::load(&config.rules.dir);
        let profile = ProfileView::of(config, &mut rules);
        let mut builder = EventBus::builder();
        let storage_events = builder.subscribe("storage", STORAGE_QUEUE);
        let engine_events = builder.subscribe("engine", ENGINE_QUEUE);
        let bus = builder.build();
        let devices_bus = bus.clone();
        let bus_monitor = bus.monitor();
        let listener = Listener::start(
            &config.sensor.socket,
            config.sensor.allowed_uid,
            bus,
            Memories {
                extensions: extensions::Parser::open(&config.extensions),
                skills: skills::Parser::open(&config.skills),
            },
        )?;

        let (journal, report) = match Journal::open(&config.journal.dir, JournalConfig::default()) {
            // Repairs are logged by `open` itself; status keeps their summary.
            Ok(opened) => opened,
            Err(error) => {
                listener.stop();
                return Err(error.into());
            }
        };
        let (alerts, alerts_in) = mpsc::sync_channel(ALERT_QUEUE);
        // Next to the journal, which is the reference.
        let stories = Stories::open(config.journal.dir.with_file_name("stories.json"));
        let history = HistoryKeeper::open(config.journal.dir.with_file_name("history.json"))
            .with(stories.clone());
        let history_view = history.view();
        let storage = storage::spawn(storage_events, journal, alerts_in, host.clone(), history);
        let storage = match storage {
            Ok(storage) => storage,
            Err(error) => {
                listener.stop();
                return Err(DaemonError::Storage(error));
            }
        };
        let ransomware = &config.ransomware;
        // Always there: the network can be cut whatever is done about programs.
        let (actor, link) = match ActorSocket::start(&ransomware.socket, ransomware.allowed_uid) {
            Ok((socket, link, answers)) => (Some(socket), Some((link, answers))),
            Err(error) => {
                tracing::error!(%error, "no socket for tw-act: NOTHING WILL BE STOPPED OR CUT");
                (None, None)
            }
        };
        let network = actor.as_ref().map(ActorSocket::network).unwrap_or_default();
        let stopper = actor.as_ref().map(ActorSocket::stopper).unwrap_or_default();
        let choice = Choice::open(
            ransomware.mode,
            config.theft.mode,
            config.stopping.file.clone(),
            config.journal.dir.with_file_name("trial.json"),
        )
        .hearing(listener.winlog());
        let refused = Refused::of(&rules, &config.rules.dir);
        let setup = EngineSetup {
            rules,
            rules_dir: config.rules.dir.clone(),
            host: host.clone(),
            tampered: report
                .tampered
                .as_ref()
                .map(|tampering| restarted(tampering, &config.journal.dir)),
            bans: Bans::open(&config.bans),
            // The first two are what `choice` says, from the first look at it.
            pauses: Pauses::new(
                ransomware.mode.unwrap_or_default(),
                config.theft.mode.unwrap_or_default(),
                config.control.mode,
                link,
            )
            .chosen_by(choice),
            network: network.clone(),
            stopper: stopper.clone(),
            allowed: config.allowed(),
            approvals: config.approvals.file.clone(),
            stories: stories.clone(),
        };
        let engine = match engine::spawn(engine_events, setup, alerts) {
            Ok(engine) => engine,
            Err(error) => {
                // The alert sender went with the failed thread: storage can finish, once nothing
                // holds the bus.
                drop(devices_bus);
                listener.stop();
                if let Err(stopped) = storage.join() {
                    tracing::error!(error = %stopped, "the journal could not be closed cleanly");
                }
                return Err(DaemonError::Engine(error));
            }
        };
        tracing::info!(journal = %config.journal.dir.display(), "journal open");
        let devices_view = DevicesView::default();
        let devices = Devices::start(config.devices.clone(), host, devices_bus, &devices_view)
            .unwrap_or_else(|error| {
                tracing::error!(%error, "cannot look at what is plugged into USB");
                None
            });
        let status = StatusSource {
            started_at,
            started,
            bus: bus_monitor,
            listener: listener.view(),
            journal: storage.journal_state(),
            last_open: status::last_open(&report),
            rules: engine.rules(),
            refused,
            alerts: storage.alerts(),
            bans: engine.bans(),
            pauses: engine.pauses(),
            network: network.clone(),
            devices: devices_view,
            profile,
            approvals: engine.approvals(),
        };
        let source = status.clone();
        let marker = tw_api::disabled_marker(&config.api.socket);
        let (api, disabled_marker) = match ApiServer::start_for_group(
            &config.api.socket,
            &config.api.group,
            move |request, asker| {
                match request {
                    Request::Status => Response::Status(Box::new(source.status())),
                    Request::History => Response::History(history_view.read()),
                    Request::CutNetwork => {
                        let after = network.cut(asker);
                        Response::Network(network::state(Some(after)).to_owned())
                    }
                    Request::Stop(alert) => {
                        Response::Stopped(named::stop(&stopper, &history_view, alert, asker))
                    }
                    Request::Story(alert) => Response::Story(stories.read(alert).map(Box::new)),
                    // One that `tw-api` knows and this daemon does not serve yet.
                    _ => Response::Error("unsupported request".to_owned()),
                }
            },
        ) {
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
                (None, write_marker(marker, &error.to_string()))
            }
        };
        Ok(Self {
            listener,
            devices,
            engine,
            actor,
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

    /// Whether the engine thread has stopped on its own, which only a panic causes: detection
    /// is off, and the daemon must shut down.
    #[must_use]
    pub fn engine_stopped(&self) -> bool {
        self.engine.is_finished()
    }

    /// Stops the listener, then lets the engine and the storage thread drain and stop, storage
    /// syncing a last time. Returns the listener's final counters and how storage ended; the
    /// engine's report is logged.
    pub fn shutdown(self) -> (ListenerCounts, Result<StorageReport, StorageError>) {
        if let Some(api) = self.api {
            api.stop();
        }
        if let Some(marker) = &self.disabled_marker {
            remove_marker(&marker.path);
        }
        if let Some(devices) = self.devices {
            devices.stop();
        }
        // Joins every connection thread: once this returns, nothing holds the bus.
        let counts = self.listener.stop();
        match self.engine.join() {
            Ok(report) => tracing::info!(
                events = report.events,
                alerts = report.alerts,
                held_back = report.held_back,
                not_handed_over = report.not_handed_over,
                "engine stopped"
            ),
            Err(error) => tracing::error!(%error, "engine stopped"),
        }
        if let Some(actor) = self.actor {
            actor.stop();
        }
        (counts, self.storage.join())
    }
}

/// What the TW-SELF-006 alert says of `tampering`, found in the journal at `dir`. The restart
/// record at the head of the new chain says the same.
fn restarted(tampering: &Tampering, dir: &Path) -> JournalRestarted {
    let quarantine = tampering
        .quarantine
        .strip_prefix(dir)
        .unwrap_or(&tampering.quarantine);
    JournalRestarted {
        // As the restart record writes it, on every system.
        quarantine: quarantine
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/"),
        last_seq: tampering.last_valid.map(|anchor| anchor.seq),
        last_hash: tampering
            .last_valid
            .map(|anchor| Sha256::from_bytes(*anchor.hash.as_bytes())),
        reason: tampering.found.to_string(),
    }
}

/// The host name alerts carry; `unknown` if it cannot be read, is empty or is too long.
fn hostname() -> Result<Hostname, ValidationError> {
    let name = tw_os::host_name().filter(|name| name.len() <= Hostname::MAX_LEN);
    Hostname::new(name.as_deref().unwrap_or("unknown"))
}

/// Records why the API is disabled at `marker`, for `tracewarden status`. Only in a directory
/// that is ours and private: elsewhere a planted link could redirect the write. `None` if it could
/// not be written.
fn write_marker(marker: PathBuf, reason: &str) -> Option<Marker> {
    let safe = marker
        .parent()
        .is_some_and(|dir| check_directory(dir).is_ok());
    if !safe {
        tracing::warn!(
            path = %marker.display(),
            "cannot record why the local API is disabled: its directory is missing or not private"
        );
        return None;
    }
    let mut end = reason.len().min(tw_api::MAX_DISABLED_REASON_BYTES);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    // A leftover file is replaced; `create_new` never follows a link planted in its place.
    remove_marker(&marker);
    match Held::create(&marker, &reason.as_bytes()[..end]) {
        Ok(held) => Some(Marker {
            path: marker,
            _held: held,
        }),
        Err(error) => {
            tracing::warn!(path = %marker.display(), %error, "cannot record why the local API is disabled");
            None
        }
    }
}

/// The reason file, held while this process lives, so that a reader can tell a file that a crash left behind.
#[derive(Debug)]
struct Marker {
    path: PathBuf,
    _held: Held,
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
