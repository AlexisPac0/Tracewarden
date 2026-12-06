//! The socket `tw-sensor` connects to (trust boundary 2, ADR 0009).
//!
//! One accept thread, and one thread per connection, at most [`MAX_CONNECTIONS`]. Every peer is
//! checked with `SO_PEERCRED` right after `accept`, before a thread is spawned or a byte read:
//! only the allowed uid gets in. Every byte after that is hostile input: a connection is closed
//! at its first malformed preamble or frame, and each kind of fault has its own counter and a
//! warning. Decoded events go to the bus, which never blocks.
//!
//! The socket is prepared, set to 0660, served and removed by [`crate::socket`], whose rules
//! for the directory and for a stale socket apply here.

use std::io::BufReader;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nix::errno::Errno;
use nix::sys::socket::UnixCredentials;
use tw_schema::Timestamp;
use tw_schema::framing::{self, FrameError};

use crate::EventBus;
use crate::socket::{Server, ServerEvent, Service, Socket, SocketError};

/// Most sensor connections served at once; more are refused and counted.
pub const MAX_CONNECTIONS: usize = 4;

/// How long a new connection has to send its preamble.
const PREAMBLE_TIMEOUT: Duration = Duration::from_secs(5);

/// Read buffer of a connection: one large event, or many small ones per system call.
const READ_BUFFER: usize = 64 * 1024;

/// Why the listener could not start: its socket could not be set up.
pub type ListenerError = SocketError;

/// An open sensor connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConnectedSensor {
    /// The sensor's pid, as the kernel reported it at connect: 0 if it is outside our pid
    /// namespace. Only informative: the pid may be reused once the sensor exits.
    pub pid: u32,
    /// When the connection was accepted.
    pub since: Timestamp,
}

/// The open sensor connections, oldest first, each with an id to remove it by.
#[derive(Debug, Default)]
struct Connected {
    next_id: u64,
    open: Vec<(u64, ConnectedSensor)>,
}

/// Lists a connection while it lives: removed when dropped, even if its thread panics.
struct Listed<'a> {
    connected: &'a Mutex<Connected>,
    id: u64,
}

impl<'a> Listed<'a> {
    fn new(connected: &'a Mutex<Connected>, pid: u32) -> Self {
        let mut list = connected.lock().unwrap_or_else(PoisonError::into_inner);
        let id = list.next_id;
        list.next_id += 1;
        // Read under the lock, so the list stays in order of time.
        let since = Timestamp::now();
        list.open.push((id, ConnectedSensor { pid, since }));
        Self { connected, id }
    }
}

impl Drop for Listed<'_> {
    fn drop(&mut self) {
        let mut list = self
            .connected
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        list.open.retain(|(id, _)| *id != self.id);
    }
}

/// What the listener saw, since it started.
///
/// Each counter is exact; read while connections are active, they are not all from one
/// instant.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ListenerCounts {
    /// Connections accepted from the allowed uid.
    pub accepted: u64,
    /// Connections refused: another uid, or credentials that could not be read.
    pub refused_peer: u64,
    /// Connections refused because [`MAX_CONNECTIONS`] were already open.
    pub refused_busy: u64,
    /// Events decoded and published on the bus.
    pub events: u64,
    /// Connections the sensor closed cleanly, between frames.
    pub closed_clean: u64,
    /// Connections closed for a missing or wrong preamble.
    pub bad_preamble: u64,
    /// Connections closed for a frame of length zero.
    pub empty: u64,
    /// Connections closed for a frame longer than the maximum.
    pub oversized: u64,
    /// Connections closed for a stream that ended inside a frame.
    pub truncated: u64,
    /// Connections closed for invalid JSON or an event that fails validation.
    pub invalid: u64,
    /// Connections closed, and accept attempts failed, because of an I/O error.
    pub io_errors: u64,
}

impl ListenerCounts {
    /// Connections closed for a protocol fault: every reason but a clean close and I/O.
    #[must_use]
    pub fn faults(&self) -> u64 {
        self.bad_preamble + self.empty + self.oversized + self.truncated + self.invalid
    }
}

#[derive(Debug, Default)]
struct Counters {
    accepted: AtomicU64,
    refused_peer: AtomicU64,
    refused_busy: AtomicU64,
    events: AtomicU64,
    closed_clean: AtomicU64,
    bad_preamble: AtomicU64,
    empty: AtomicU64,
    oversized: AtomicU64,
    truncated: AtomicU64,
    invalid: AtomicU64,
    io_errors: AtomicU64,
}

/// Adds one. Relaxed: these are statistics, exact but not ordered with other memory.
fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

impl Counters {
    fn snapshot(&self) -> ListenerCounts {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        ListenerCounts {
            accepted: read(&self.accepted),
            refused_peer: read(&self.refused_peer),
            refused_busy: read(&self.refused_busy),
            events: read(&self.events),
            closed_clean: read(&self.closed_clean),
            bad_preamble: read(&self.bad_preamble),
            empty: read(&self.empty),
            oversized: read(&self.oversized),
            truncated: read(&self.truncated),
            invalid: read(&self.invalid),
            io_errors: read(&self.io_errors),
        }
    }

    fn fault(&self, error: &FrameError) -> &AtomicU64 {
        match error {
            FrameError::BadPreamble => &self.bad_preamble,
            FrameError::Empty => &self.empty,
            FrameError::Oversized { .. } => &self.oversized,
            FrameError::Truncated => &self.truncated,
            FrameError::Invalid(_) => &self.invalid,
            // `Io`, and any kind added later.
            _ => &self.io_errors,
        }
    }
}

/// The running listener. Stop it with [`Listener::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct Listener {
    server: Server,
    view: ListenerView,
}

/// Reads a listener's counters and open connections from another thread, for status.
#[derive(Debug, Clone)]
pub(crate) struct ListenerView {
    counters: Arc<Counters>,
    connected: Arc<Mutex<Connected>>,
}

impl ListenerView {
    pub(crate) fn counts(&self) -> ListenerCounts {
        self.counters.snapshot()
    }

    pub(crate) fn sensors(&self) -> Vec<ConnectedSensor> {
        let list = self
            .connected
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        list.open.iter().map(|(_, sensor)| *sensor).collect()
    }
}

impl Listener {
    /// Prepares the socket at `path`, then serves it from a new thread, publishing every event
    /// on `bus`. Only peers whose uid is `allowed_uid` are served.
    ///
    /// # Errors
    ///
    /// Fails if the directory or the socket path is unsafe or in use (see [`ListenerError`]), or
    /// if a system call fails.
    pub fn start(path: &Path, allowed_uid: u32, bus: EventBus) -> Result<Self, ListenerError> {
        let socket = Socket::bind(path, None)?;
        let counters = Arc::new(Counters::default());
        let connected = Arc::new(Mutex::new(Connected::default()));
        let service = Arc::new(Sensors {
            allowed_uid,
            bus,
            counters: Arc::clone(&counters),
            connected: Arc::clone(&connected),
        });
        let server =
            Server::start(socket, service, MAX_CONNECTIONS, "tw-sensor").map_err(|source| {
                ListenerError::Io {
                    action: "start the listener thread for",
                    path: path.to_path_buf(),
                    source,
                }
            })?;
        tracing::info!(path = %path.display(), allowed_uid, "listening for the sensor");
        Ok(Self {
            server,
            view: ListenerView {
                counters,
                connected,
            },
        })
    }

    /// The counters so far.
    #[must_use]
    pub fn counts(&self) -> ListenerCounts {
        self.view.counts()
    }

    /// The open sensor connections, oldest first. A connection is listed by its own thread,
    /// just after it is counted as accepted.
    #[must_use]
    pub fn sensors(&self) -> Vec<ConnectedSensor> {
        self.view.sensors()
    }

    /// A handle that reads the counters and connections from another thread.
    pub(crate) fn view(&self) -> ListenerView {
        self.view.clone()
    }

    /// Stops listening (the socket file is removed first, so a sensor cannot reconnect to a
    /// stopping `tw-core`), then closes every connection and waits for their threads. Returns
    /// the final counters.
    ///
    /// Once this returns, no thread of the listener holds the bus any more.
    pub fn stop(mut self) -> ListenerCounts {
        self.server.stop();
        self.view.counts()
    }
}

/// The sensor side of the socket: who gets in, and what a connection carries.
struct Sensors {
    allowed_uid: u32,
    bus: EventBus,
    counters: Arc<Counters>,
    connected: Arc<Mutex<Connected>>,
}

impl Service for Sensors {
    fn admit(&self, credentials: Result<UnixCredentials, Errno>) -> bool {
        // The pid is 0 when the peer is outside our pid namespace; it is only logged.
        match credentials {
            Ok(cred) if cred.uid() == self.allowed_uid => true,
            Ok(cred) => {
                bump(&self.counters.refused_peer);
                tracing::warn!(
                    uid = cred.uid(),
                    pid = cred.pid(),
                    allowed_uid = self.allowed_uid,
                    "refused a sensor connection from another user"
                );
                false
            }
            Err(error) => {
                bump(&self.counters.refused_peer);
                tracing::warn!(%error, "refused a sensor connection: unreadable credentials");
                false
            }
        }
    }

    fn note(&self, event: ServerEvent<'_>) {
        match event {
            ServerEvent::Accepted => bump(&self.counters.accepted),
            ServerEvent::Busy { open } => {
                bump(&self.counters.refused_busy);
                tracing::warn!(open, "refused a sensor connection: too many open");
            }
            ServerEvent::AcceptFailed(error) => {
                bump(&self.counters.io_errors);
                tracing::warn!(%error, "accepting a sensor connection failed");
            }
            ServerEvent::SpawnFailed(error) => {
                bump(&self.counters.io_errors);
                tracing::warn!(%error, "could not serve a sensor connection");
            }
        }
    }

    fn serve(&self, stream: UnixStream, peer: UnixCredentials) {
        let pid = u32::try_from(peer.pid()).unwrap_or(0);
        let _listed = Listed::new(&self.connected, pid);
        serve(&stream, &self.bus, &self.counters);
    }
}

/// Serves one connection until it ends or breaks the protocol.
fn serve(stream: &UnixStream, bus: &EventBus, counters: &Counters) {
    let result = read_events(stream, bus, counters);
    match result {
        Ok(()) => {
            bump(&counters.closed_clean);
            tracing::info!("the sensor closed its connection");
        }
        Err(error) => {
            bump(counters.fault(&error));
            tracing::warn!(%error, "closed a sensor connection");
        }
    }
    // Dropping the stream closes the connection.
}

fn read_events(stream: &UnixStream, bus: &EventBus, counters: &Counters) -> Result<(), FrameError> {
    let mut reader = BufReader::with_capacity(READ_BUFFER, stream);
    stream.set_read_timeout(Some(PREAMBLE_TIMEOUT))?;
    framing::read_preamble(&mut reader)?;
    // A quiet sensor is normal: once it has identified itself, wait as long as it needs.
    stream.set_read_timeout(None)?;
    while let Some(event) = framing::read_frame(&mut reader)? {
        bus.publish(event);
        bump(&counters.events);
    }
    Ok(())
}
