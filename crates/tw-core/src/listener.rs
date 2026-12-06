//! The socket `tw-sensor` connects to (trust boundary 2, ADR 0009).
//!
//! One accept thread, and one thread per connection, at most [`MAX_CONNECTIONS`]. Every peer is
//! checked with `SO_PEERCRED` right after `accept`, before a thread is spawned or a byte read:
//! only the allowed uid gets in. Every byte after that is hostile input: a connection is closed
//! at its first malformed preamble or frame, and each kind of fault has its own counter and a
//! warning. Decoded events go to the bus, which never blocks.
//!
//! The socket's directory is created with mode 0750 if missing; an existing one must already be
//! owned by this process's user and give nothing to others nor write access to its group. Its
//! mode is never changed, so a wrong path such as `/tmp` cannot loosen or break a system
//! directory. A stale socket left by a crash is replaced, a live one or any other file is not.
//! The socket is set to 0660 and removed on [`Listener::stop`].

use std::fs::{self, DirBuilder, Permissions};
use std::io::{self, BufReader};
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use nix::sys::socket::getsockopt;
use nix::sys::socket::sockopt::PeerCredentials;
use tw_schema::framing::{self, FrameError};

use crate::EventBus;

/// Most sensor connections served at once; more are refused and counted.
pub const MAX_CONNECTIONS: usize = 4;

/// How often the accept thread checks whether it must stop.
const ACCEPT_POLL: Duration = Duration::from_millis(100);

/// How long a new connection has to send its preamble.
const PREAMBLE_TIMEOUT: Duration = Duration::from_secs(5);

/// Read buffer of a connection: one large event, or many small ones per system call.
const READ_BUFFER: usize = 64 * 1024;

/// Why the listener could not start.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ListenerError {
    /// A system call failed.
    #[error("cannot {action} {path}: {source}")]
    Io {
        /// What was being done.
        action: &'static str,
        /// The file involved.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
    /// The socket path has no parent directory.
    #[error("{0} has no parent directory")]
    NoDirectory(PathBuf),
    /// The socket's directory is not a directory; a symbolic link is refused too.
    #[error("{0} is not a directory (a symbolic link is refused)")]
    NotADirectory(PathBuf),
    /// The socket's directory belongs to another user.
    #[error("{path} belongs to uid {owner}, not to this process's uid {expected}")]
    DirectoryOwner {
        /// The directory.
        path: PathBuf,
        /// Its owner.
        owner: u32,
        /// The effective uid of this process.
        expected: u32,
    },
    /// The socket's directory lets its group write or others in.
    #[error("{path} has mode {mode:o}; it must be 0750 or tighter, and is left unchanged")]
    DirectoryTooOpen {
        /// The directory.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// Something other than a socket exists at the socket path.
    #[error("{0} exists and is not a socket; refusing to replace it")]
    NotASocket(PathBuf),
    /// Another process accepts connections on the socket path.
    #[error("another process is already listening on {0}")]
    AlreadyRunning(PathBuf),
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
    stop: Arc<AtomicBool>,
    counters: Arc<Counters>,
    thread: Option<JoinHandle<()>>,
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
        let socket = bind(path)?;
        let io_error = |action| {
            move |source| ListenerError::Io {
                action,
                path: path.to_path_buf(),
                source,
            }
        };
        socket
            .set_nonblocking(true)
            .map_err(io_error("set non-blocking mode on"))?;
        let identity = fs::symlink_metadata(path)
            .map(|meta| (meta.dev(), meta.ino()))
            .map_err(io_error("inspect"))?;

        let stop = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(Counters::default());
        let accept = AcceptLoop {
            socket,
            path: path.to_path_buf(),
            identity,
            allowed_uid,
            bus,
            stop: Arc::clone(&stop),
            counters: Arc::clone(&counters),
            connections: Vec::new(),
        };
        let thread = thread::Builder::new()
            .name("tw-sensor-listener".to_owned())
            .spawn(move || accept.run())
            .map_err(io_error("start the listener thread for"))?;
        tracing::info!(path = %path.display(), allowed_uid, "listening for the sensor");
        Ok(Self {
            stop,
            counters,
            thread: Some(thread),
        })
    }

    /// The counters so far.
    #[must_use]
    pub fn counts(&self) -> ListenerCounts {
        self.counters.snapshot()
    }

    /// Stops accepting, closes every connection, waits for their threads, and removes the
    /// socket file. Returns the final counters.
    ///
    /// Once this returns, no thread of the listener holds the bus any more.
    pub fn stop(mut self) -> ListenerCounts {
        self.shut_down();
        self.counters.snapshot()
    }

    fn shut_down(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                tracing::error!("the sensor listener thread panicked");
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.shut_down();
    }
}

/// An open connection: a handle to close it, and the thread serving it.
struct Connection {
    stream: UnixStream,
    thread: JoinHandle<()>,
}

struct AcceptLoop {
    socket: UnixListener,
    path: PathBuf,
    /// Device and inode of the socket file, so only our own file is removed at the end.
    identity: (u64, u64),
    allowed_uid: u32,
    bus: EventBus,
    stop: Arc<AtomicBool>,
    counters: Arc<Counters>,
    connections: Vec<Connection>,
}

impl AcceptLoop {
    fn run(mut self) {
        while !self.stop.load(Ordering::Acquire) {
            self.reap_finished();
            match self.socket.accept() {
                Ok((stream, _)) => self.admit(stream),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    // Out of file descriptors, for instance: wait rather than spin.
                    bump(&self.counters.io_errors);
                    tracing::warn!(%error, "accepting a sensor connection failed");
                    thread::sleep(ACCEPT_POLL);
                }
            }
        }
        self.close_all();
        self.remove_socket_file();
    }

    fn admit(&mut self, stream: UnixStream) {
        // Checked first: a refused peer gets neither a thread nor a single byte read. The pid is
        // 0 when the peer is outside our pid namespace; it is only logged.
        match getsockopt(&stream, PeerCredentials) {
            Ok(cred) if cred.uid() == self.allowed_uid => {}
            Ok(cred) => {
                bump(&self.counters.refused_peer);
                tracing::warn!(
                    uid = cred.uid(),
                    pid = cred.pid(),
                    allowed_uid = self.allowed_uid,
                    "refused a sensor connection from another user"
                );
                return;
            }
            Err(error) => {
                bump(&self.counters.refused_peer);
                tracing::warn!(%error, "refused a sensor connection: unreadable credentials");
                return;
            }
        }
        if self.connections.len() >= MAX_CONNECTIONS {
            bump(&self.counters.refused_busy);
            tracing::warn!(
                open = self.connections.len(),
                "refused a sensor connection: too many open"
            );
            return;
        }
        if let Err(error) = self.spawn_connection(stream) {
            bump(&self.counters.io_errors);
            tracing::warn!(%error, "could not serve a sensor connection");
        }
    }

    fn spawn_connection(&mut self, stream: UnixStream) -> io::Result<()> {
        // Linux does not pass non-blocking mode to accepted sockets, but say so anyway.
        stream.set_nonblocking(false)?;
        let handle = stream.try_clone()?;
        let bus = self.bus.clone();
        let counters = Arc::clone(&self.counters);
        let thread = thread::Builder::new()
            .name("tw-sensor-conn".to_owned())
            .spawn(move || serve(&stream, &bus, &counters))?;
        bump(&self.counters.accepted);
        self.connections.push(Connection {
            stream: handle,
            thread,
        });
        Ok(())
    }

    fn reap_finished(&mut self) {
        let (finished, open) = std::mem::take(&mut self.connections)
            .into_iter()
            .partition(|connection| connection.thread.is_finished());
        self.connections = open;
        join_all(finished);
    }

    fn close_all(&mut self) {
        for connection in &self.connections {
            // Ends the blocking read of the connection's thread.
            let _ = connection.stream.shutdown(Shutdown::Both);
        }
        join_all(std::mem::take(&mut self.connections));
    }

    fn remove_socket_file(&self) {
        // Only if the file is still ours: another instance may have replaced it meanwhile.
        let ours = fs::symlink_metadata(&self.path)
            .is_ok_and(|meta| (meta.dev(), meta.ino()) == self.identity);
        if ours {
            if let Err(error) = fs::remove_file(&self.path) {
                tracing::warn!(path = %self.path.display(), %error, "could not remove the socket");
            }
        }
    }
}

fn join_all(connections: Vec<Connection>) {
    for connection in connections {
        if connection.thread.join().is_err() {
            tracing::error!("a sensor connection thread panicked");
        }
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

/// Checks the directory and any file already at `path`, then binds the socket and sets its mode.
fn bind(path: &Path) -> Result<UnixListener, ListenerError> {
    let io_error = |action, path: &Path| {
        let path = path.to_path_buf();
        move |source| ListenerError::Io {
            action,
            path,
            source,
        }
    };
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| ListenerError::NoDirectory(path.to_path_buf()))?;
    prepare_directory(dir)?;

    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(source) => return Err(io_error("inspect", path)(source)),
        Ok(meta) if !meta.file_type().is_socket() => {
            return Err(ListenerError::NotASocket(path.to_path_buf()));
        }
        Ok(_) => match UnixStream::connect(path) {
            Ok(_) => return Err(ListenerError::AlreadyRunning(path.to_path_buf())),
            // Nobody listens: a crashed instance left it behind.
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                tracing::info!(path = %path.display(), "removing a stale socket");
                fs::remove_file(path).map_err(io_error("remove the stale socket", path))?;
            }
            Err(source) => return Err(io_error("probe the existing socket", path)(source)),
        },
    }

    let socket = UnixListener::bind(path).map_err(io_error("bind", path))?;
    // Until this chmod the socket has the umask's mode; the 0750 directory guards it meanwhile.
    fs::set_permissions(path, Permissions::from_mode(0o660))
        .map_err(io_error("set the mode of", path))?;
    Ok(socket)
}

/// Creates the directory with mode 0750 if missing; otherwise checks it without changing it.
fn prepare_directory(dir: &Path) -> Result<(), ListenerError> {
    let io_error = |action| {
        move |source| ListenerError::Io {
            action,
            path: dir.to_path_buf(),
            source,
        }
    };
    match DirBuilder::new().mode(0o750).create(dir) {
        Ok(()) => {
            // The umask may have removed bits; this directory is ours, so set them exactly.
            fs::set_permissions(dir, Permissions::from_mode(0o750))
                .map_err(io_error("set the mode of"))?;
            return Ok(());
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(source) => return Err(io_error("create")(source)),
    }
    let meta = fs::symlink_metadata(dir).map_err(io_error("inspect"))?;
    if !meta.file_type().is_dir() {
        return Err(ListenerError::NotADirectory(dir.to_path_buf()));
    }
    let expected = nix::unistd::geteuid().as_raw();
    if meta.uid() != expected {
        return Err(ListenerError::DirectoryOwner {
            path: dir.to_path_buf(),
            owner: meta.uid(),
            expected,
        });
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o027 != 0 {
        return Err(ListenerError::DirectoryTooOpen {
            path: dir.to_path_buf(),
            mode,
        });
    }
    Ok(())
}
