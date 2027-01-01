//! The socket `tw-sensor` connects to (trust boundary 2, ADR 0009).
//!
//! One accept thread, and one thread per connection, at most [`MAX_CONNECTIONS`]. Every peer is
//! checked with `SO_PEERCRED` right after `accept`, before a thread is spawned or a byte read:
//! only the allowed uid gets in. Every byte after that is hostile input: a connection is closed
//! at its first malformed preamble or frame, and each kind of fault has its own counter and a
//! warning. Decoded events go to the bus, which never blocks. A log event is followed by the
//! authentication events it reports, if any ([`crate::auth`]), built here so that nothing else
//! can come between them or fill a queue of its own. Lines of an access log are replaced by the web
//! requests that matter in them ([`crate::web`]).
//!
//! The socket is prepared, set to 0660, served and removed by [`crate::socket`], whose rules
//! for the directory and for a stale socket apply here.
//!
//! At stop, `tw-core` stops listening, then closes each connection. Frames the sensor already
//! wrote stay readable after the close: they are read and published, so every write that
//! succeeded on the sensor's side reaches the bus. This drain is bounded by
//! [`DRAIN_DEADLINE`], so a hostile or stuck peer cannot delay shutdown or the final journal
//! sync; a connection still being read then is cut, logged and counted.

use std::io::{self, BufReader};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use tw_os::net::UnixStream;
use tw_schema::framing::{self, FrameError};
use tw_schema::{Event, Timestamp};

use crate::EventBus;
use crate::auth::{self, AuthCounts};
use crate::detour;
use crate::extensions;
use crate::firewall;
use crate::packages;
use crate::pasted;
use crate::skills;
use crate::socket::{Peer, Server, ServerEvent, Service, Socket, SocketError};
use crate::web::{self, WebCounts};
use crate::winlog;

/// Most sensor connections served at once; more are refused and counted.
pub const MAX_CONNECTIONS: usize = 4;

/// The source of the events that say that a sensor is alive, and which process it is: `tw_sensor::heartbeat`.
const HEARTBEAT: &str = "tw-sensor.heartbeat";

/// How long, at stop, `tw-core` keeps reading the frames already sent on its connections.
pub const DRAIN_DEADLINE: Duration = Duration::from_secs(1);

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
    /// The sensor's pid, as the kernel reported it at connect, or as it says itself where the kernel does not, as on Windows. 0 until it does. Only informative:
    /// the pid may be reused once the sensor exits.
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

    /// Takes the number that the sensor gives itself, if nobody else gave one.
    fn hear(&self, event: &Event) {
        if event.source.as_str() != HEARTBEAT {
            return;
        }
        let Some(pid) = event.actor().map(|actor| actor.pid) else {
            return;
        };
        let mut list = self
            .connected
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let own = list.open.iter_mut().find(|(id, _)| *id == self.id);
        if let Some((_, sensor)) = own.filter(|(_, sensor)| sensor.pid == 0) {
            sensor.pid = pid;
        }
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

/// What reads the log events, each for its own kind. Clones share their state.
#[derive(Debug, Clone, Default)]
struct Parsers {
    auth: auth::Parser,
    web: web::Parser,
    winlog: winlog::Parser,
    extensions: extensions::Parser,
    skills: skills::Parser,
    packages: packages::Parser,
    firewall: firewall::Parser,
    detour: detour::Parser,
}

/// What is remembered from one run to the next, of what the sensors send.
#[derive(Debug, Clone, Default)]
pub struct Memories {
    /// The extensions of the browsers.
    pub extensions: extensions::Parser,
    /// The skills of coding assistants.
    pub skills: skills::Parser,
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
    /// Events received and decoded.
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
    /// Connections whose remaining frames were not all read at stop, because
    /// [`DRAIN_DEADLINE`] passed.
    pub cut_at_shutdown: u64,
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
    cut_at_shutdown: AtomicU64,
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
            cut_at_shutdown: read(&self.cut_at_shutdown),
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
    parsers: Parsers,
}

impl ListenerView {
    pub(crate) fn counts(&self) -> ListenerCounts {
        self.counters.snapshot()
    }

    pub(crate) fn auth_counts(&self) -> AuthCounts {
        self.parsers.auth.counts()
    }

    pub(crate) fn web_counts(&self) -> WebCounts {
        self.parsers.web.counts()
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
    /// on `bus`. Only peers whose uid is `allowed_uid` are served. `memories` outlive this run.
    ///
    /// # Errors
    ///
    /// Fails if the directory or the socket path is unsafe or in use (see [`ListenerError`]), or
    /// if a system call fails.
    pub fn start(
        path: &Path,
        allowed_uid: u32,
        bus: EventBus,
        memories: Memories,
    ) -> Result<Self, ListenerError> {
        let socket = Socket::bind(path, None)?;
        let counters = Arc::new(Counters::default());
        let connected = Arc::new(Mutex::new(Connected::default()));
        let parsers = Parsers {
            extensions: memories.extensions,
            skills: memories.skills,
            ..Parsers::default()
        };
        let service = Arc::new(Sensors {
            allowed_uid,
            bus,
            counters: Arc::clone(&counters),
            connected: Arc::clone(&connected),
            drain_until: OnceLock::new(),
            parsers: parsers.clone(),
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
                parsers,
            },
        })
    }

    /// The counters so far.
    #[must_use]
    pub fn counts(&self) -> ListenerCounts {
        self.view.counts()
    }

    /// What was read of the log records received, so far.
    #[must_use]
    pub fn auth_counts(&self) -> AuthCounts {
        self.view.auth_counts()
    }

    /// The open sensor connections, oldest first. A connection is listed by its own thread,
    /// just after it is counted as accepted.
    #[must_use]
    pub fn sensors(&self) -> Vec<ConnectedSensor> {
        self.view.sensors()
    }

    /// What reads the records of Windows, for whoever wants them told again.
    pub(crate) fn winlog(&self) -> winlog::Parser {
        self.view.parsers.winlog.clone()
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
    /// Set at stop: connections read what is left until then.
    drain_until: OnceLock<Instant>,
    parsers: Parsers,
}

impl Service for Sensors {
    fn admit(&self, peer: &io::Result<Peer>) -> bool {
        match peer {
            Ok(peer) if peer.uid == self.allowed_uid => true,
            Ok(peer) => {
                bump(&self.counters.refused_peer);
                tracing::warn!(
                    uid = peer.uid,
                    pid = peer.pid,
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

    fn serve(&self, stream: UnixStream, peer: Peer) {
        let listed = Listed::new(&self.connected, peer.pid);
        serve(
            &stream,
            &listed,
            &self.bus,
            &self.parsers,
            &self.counters,
            &self.drain_until,
        );
    }

    fn stopping(&self) {
        let _ = self.drain_until.set(Instant::now() + DRAIN_DEADLINE);
    }
}

/// Why a connection stopped being read.
enum Closed {
    /// A malformed preamble or frame, or an I/O error.
    Fault(FrameError),
    /// `tw-core` is stopping and [`DRAIN_DEADLINE`] passed with frames possibly left unread.
    DrainDeadline,
}

impl From<FrameError> for Closed {
    fn from(error: FrameError) -> Self {
        Self::Fault(error)
    }
}

impl From<std::io::Error> for Closed {
    fn from(error: std::io::Error) -> Self {
        Self::Fault(FrameError::Io(error))
    }
}

/// Serves one connection until it ends, breaks the protocol, or the drain at stop ends.
fn serve(
    stream: &UnixStream,
    listed: &Listed<'_>,
    bus: &EventBus,
    parsers: &Parsers,
    counters: &Counters,
    drain_until: &OnceLock<Instant>,
) {
    match read_events(stream, listed, bus, parsers, counters, drain_until) {
        Ok(()) => {
            bump(&counters.closed_clean);
            tracing::info!("the sensor connection ended");
        }
        Err(Closed::Fault(error)) => {
            bump(counters.fault(&error));
            tracing::warn!(%error, "closed a sensor connection");
        }
        Err(Closed::DrainDeadline) => {
            bump(&counters.cut_at_shutdown);
            tracing::warn!(
                deadline_ms = DRAIN_DEADLINE.as_millis(),
                "stopped reading a sensor connection at the shutdown deadline; events it still \
                 held are lost"
            );
        }
    }
    // Dropping the stream closes the connection.
}

fn read_events(
    stream: &UnixStream,
    listed: &Listed<'_>,
    bus: &EventBus,
    parsers: &Parsers,
    counters: &Counters,
    drain_until: &OnceLock<Instant>,
) -> Result<(), Closed> {
    let mut reader = BufReader::with_capacity(READ_BUFFER, stream);
    stream.set_read_timeout(Some(PREAMBLE_TIMEOUT))?;
    framing::read_preamble(&mut reader)?;
    // A quiet sensor is normal: once it has identified itself, wait as long as it needs.
    stream.set_read_timeout(None)?;
    let hear = |event: &Event| listed.hear(event);
    read_frames(&mut reader, &hear, bus, parsers, counters, drain_until)
}

/// Publishes every frame until the end of the stream, or until the drain deadline once set. Each is given to `hear` first.
///
/// After `tw-core` closes a connection, reads never wait: they return what the sensor already
/// wrote, then the end of the stream. The deadline bounds that drain all the same.
fn read_frames(
    reader: &mut impl std::io::Read,
    hear: &dyn Fn(&Event),
    bus: &EventBus,
    parsers: &Parsers,
    counters: &Counters,
    drain_until: &OnceLock<Instant>,
) -> Result<(), Closed> {
    loop {
        if drain_until
            .get()
            .is_some_and(|&until| Instant::now() >= until)
        {
            return Err(Closed::DrainDeadline);
        }
        let Some(mut event) = framing::read_frame(reader)? else {
            return Ok(());
        };
        bump(&counters.events);
        hear(&event);
        parsers.winlog.name_writer(&mut event);
        if !parsers.firewall.settle(&mut event, Instant::now()) {
            continue;
        }
        parsers.detour.complete(&mut event, Instant::now());
        let kept_elsewhere = parsers
            .extensions
            .parse(&event)
            .or_else(|| parsers.skills.parse(&event))
            .or_else(|| parsers.packages.parse(&event))
            .or_else(|| parsers.web.parse(&event))
            .or_else(|| parsers.winlog.parse(&event));
        let parsed = match kept_elsewhere {
            // Not the lines themselves: the web server keeps them (ADR 0018), and so do Windows (ADR 0032) and the browsers (ADR 0053). Nor the files of a skill (ADR 0067) or of a package (ADR 0070).
            Some(events) => events,
            None => {
                let mut others = parsers.auth.parse(&event);
                others.extend(parsers.winlog.openings_behind(&event));
                others.extend(parsers.firewall.parse(&event, Instant::now()));
                others.extend(pasted::parse(&event));
                others.extend(parsers.skills.hear(&event));
                others.extend(parsers.detour.hear(&event, Instant::now()));
                // The log event first: the others point back at it.
                bus.publish(event);
                others
            }
        };
        for mut event in parsed {
            // Those that start on Windows: nothing of what they change is only known by their command.
            let _ = parsers.detour.hear(&event, Instant::now());
            let runs = parsers.skills.hear(&event);
            if parsers.firewall.settle(&mut event, Instant::now()) {
                bus.publish(event);
            }
            if let Some(runs) = runs {
                bus.publish(runs);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

    use std::io::Cursor;
    use std::num::NonZeroUsize;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use tw_schema::framing;
    use tw_schema::{
        Action, Argv, Body, Event, EventId, FilePath, Hostname, LogRecord, Process, ProcessTarget,
        Source, Start, Target, Timestamp,
    };

    use super::Parsers;
    use super::{Closed, Connected, Counters, Listed, read_frames};
    use crate::EventBus;

    fn frames(count: usize) -> Cursor<Vec<u8>> {
        let event = Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: Hostname::new("test-host").unwrap(),
            source: Source::new("tw-sensor.heartbeat").unwrap(),
            action: Action::new("heartbeat").unwrap(),
            body: Body::Act {
                actor: Process {
                    pid: 1,
                    ppid: Some(0),
                    uid: 0,
                    exe: FilePath::new("/usr/bin/tw-sensor").unwrap(),
                },
                target: Target::Process(ProcessTarget {
                    exe: FilePath::new("/usr/bin/tw-sensor").unwrap(),
                    argv: Argv::truncating(["tw-sensor"]),
                    start: Start::default(),
                }),
            },
            container: None,
            caused_by: None,
            seals: Vec::new(),
        };
        let frame = framing::encode_frame(&event).unwrap();
        Cursor::new(frame.repeat(count))
    }

    fn bus() -> EventBus {
        let mut builder = EventBus::builder();
        let _ = builder.subscribe("test", NonZeroUsize::new(16).unwrap());
        builder.build()
    }

    #[test]
    fn a_sensor_without_a_number_takes_the_one_it_says() {
        let connected = Mutex::new(Connected::default());
        let (unknown, known) = (Listed::new(&connected, 0), Listed::new(&connected, 77));
        for listed in [&unknown, &known] {
            let result = read_frames(
                &mut frames(2),
                &|event| listed.hear(event),
                &bus(),
                &Parsers::default(),
                &Counters::default(),
                &OnceLock::new(),
            );
            assert!(result.is_ok());
        }
        let pids: Vec<u32> = connected
            .lock()
            .unwrap()
            .open
            .iter()
            .map(|(_, sensor)| sensor.pid)
            .collect();
        // What the kernel said is not replaced.
        assert_eq!(pids, [1, 77]);
    }

    #[test]
    fn without_a_stop_every_frame_is_read() {
        let counters = Counters::default();
        let result = read_frames(
            &mut frames(3),
            &|_| {},
            &bus(),
            &Parsers::default(),
            &counters,
            &OnceLock::new(),
        );
        assert!(result.is_ok());
        assert_eq!(counters.snapshot().events, 3);
    }

    #[test]
    fn past_the_drain_deadline_nothing_more_is_read() {
        let counters = Counters::default();
        let deadline = OnceLock::new();
        deadline.set(Instant::now()).unwrap();
        let result = read_frames(
            &mut frames(3),
            &|_| {},
            &bus(),
            &Parsers::default(),
            &counters,
            &deadline,
        );
        assert!(matches!(result, Err(Closed::DrainDeadline)));
        assert_eq!(counters.snapshot().events, 0);
    }

    #[test]
    fn before_the_drain_deadline_what_is_left_is_read() {
        let counters = Counters::default();
        let deadline = OnceLock::new();
        deadline
            .set(Instant::now() + Duration::from_secs(60))
            .unwrap();
        let result = read_frames(
            &mut frames(3),
            &|_| {},
            &bus(),
            &Parsers::default(),
            &counters,
            &deadline,
        );
        assert!(result.is_ok());
        assert_eq!(counters.snapshot().events, 3);
    }
    #[test]
    fn a_log_event_is_followed_by_the_attempts_it_reports() {
        let record = r#"{"MESSAGE":"pam_unix(sudo:auth): 2 more authentication failures; tty= rhost=  user=al",
            "_EXE":"/usr/bin/sudo","_PID":"7","_UID":"1000","_TRANSPORT":"syslog",
            "__REALTIME_TIMESTAMP":"1797000000123456"}"#;
        let log = Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: Hostname::new("test-host").unwrap(),
            source: Source::new("tw-sensor.journald").unwrap(),
            action: Action::new("record").unwrap(),
            body: Body::Log(LogRecord::truncating(record)),
            container: None,
            caused_by: None,
            seals: Vec::new(),
        };
        let mut builder = EventBus::builder();
        let events = builder.subscribe("test", NonZeroUsize::new(16).unwrap());
        let bus = builder.build();
        let (parsers, counters) = (Parsers::default(), Counters::default());
        let mut reader = Cursor::new(framing::encode_frame(&log).unwrap());
        assert!(
            read_frames(
                &mut reader,
                &|_| {},
                &bus,
                &parsers,
                &counters,
                &OnceLock::new()
            )
            .is_ok()
        );
        assert_eq!(*events.try_recv().unwrap(), log);
        for _ in 0..2 {
            assert_eq!(events.try_recv().unwrap().caused_by, Some(log.id));
        }
        assert!(events.try_recv().is_none());
        // Only what the sensor sent counts as received.
        assert_eq!(counters.snapshot().events, 1);
        assert_eq!(parsers.auth.counts().events, 2);
    }

    #[test]
    fn lines_of_a_web_log_are_replaced_by_what_matters_in_them() {
        let lines = "203.0.113.7 - - [23/Dec/2026:09:55:01 +0000] \"GET / HTTP/1.1\" 200 5\n\
                     203.0.113.7 - - [23/Dec/2026:09:55:02 +0000] \"GET /.env HTTP/1.1\" 404 5\n";
        let log = FilePath::new("/var/log/nginx/access.log").unwrap();
        let block = Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: Hostname::new("test-host").unwrap(),
            source: Source::new("scan.web").unwrap(),
            action: Action::new("lines").unwrap(),
            body: Body::Log(LogRecord::truncating(lines).read_from(log)),
            container: None,
            caused_by: None,
            seals: Vec::new(),
        };
        let mut builder = EventBus::builder();
        let events = builder.subscribe("test", NonZeroUsize::new(16).unwrap());
        let bus = builder.build();
        let (parsers, counters) = (Parsers::default(), Counters::default());
        let mut reader = Cursor::new(framing::encode_frame(&block).unwrap());
        assert!(
            read_frames(
                &mut reader,
                &|_| {},
                &bus,
                &parsers,
                &counters,
                &OnceLock::new()
            )
            .is_ok()
        );
        let request = events.try_recv().unwrap();
        assert_eq!(request.category(), tw_schema::Category::WebRequest);
        assert!(events.try_recv().is_none(), "nor the block itself");
        assert_eq!(counters.snapshot().events, 1);
        assert_eq!(parsers.web.counts().requests, 2);
        assert_eq!(parsers.auth.counts(), crate::auth::AuthCounts::default());
    }
}
