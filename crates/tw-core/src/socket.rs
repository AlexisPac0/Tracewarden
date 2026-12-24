//! What tw-core's Unix sockets share: the sensor socket (ADR 0009) and the local API (ADR 0010).
//!
//! `Socket::bind` prepares the directory and the path, binds, and sets the socket's mode and
//! group. A `Server` accepts connections on a thread of its own: it reads each peer's
//! credentials, lets its `Service` admit or refuse it before a byte is read, caps the
//! connections served at once, and serves each admitted one on a thread. Stopping it first
//! stops listening (removes the socket file if it is still ours and closes the socket), then
//! closes every connection and joins every thread.
//!
//! The directory is created with mode 0750 if missing; an existing one must already be owned
//! by this process's user and give nothing to others nor write access to its group. Its mode
//! is never changed, so a wrong path such as `/tmp/x.sock` cannot make a root process loosen or
//! break a system directory. A stale socket left by a crash is replaced, a live one or any
//! other file is not.
//!
//! What differs between the two systems is in `files`. On Windows there are no modes: the access list of the directory says who
//! may connect, and the installation writes it (ADR 0031).

use std::fs;
use std::io;
use std::net::Shutdown;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use tw_os::net::{UnixListener, UnixStream};

#[cfg_attr(unix, path = "socket/linux.rs")]
#[cfg_attr(windows, path = "socket/windows.rs")]
mod files;

pub(crate) use files::check_directory;
use files::{Identity, prepare_directory};

/// How often the accept thread checks whether it must stop.
const ACCEPT_POLL: Duration = Duration::from_millis(100);

/// Why a socket could not be set up.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SocketError {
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
    /// The socket's directory lets somebody else in, or its access list cannot be read. Only on Windows.
    #[error(
        "{path} can be written by {who}; it must be left to the administrators and to this program"
    )]
    DirectoryNotPrivate {
        /// The directory.
        path: PathBuf,
        /// Who: a SID, or why it cannot be known.
        who: String,
    },
    /// Something other than a socket exists at the socket path.
    #[error("{0} exists and is not a socket; refusing to replace it")]
    NotASocket(PathBuf),
    /// Another process accepts connections on the socket path.
    #[error("another process is already listening on {0}")]
    AlreadyRunning(PathBuf),
}

/// Who is at the other end, as the kernel says it when they connect.
///
/// On Windows it says nothing, and all are zero: whoever could connect was let in by the access list of the directory, which only the
/// administrators write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Peer {
    /// Their process; 0 when it is not known, or outside our pid namespace.
    pub(crate) pid: u32,
    /// Their user.
    pub(crate) uid: u32,
    /// Their first group.
    pub(crate) gid: u32,
}

/// A bound socket, not yet served.
#[derive(Debug)]
pub(crate) struct Socket {
    listener: UnixListener,
    path: PathBuf,
    /// Tells the socket file from another at the same path, so only our own file is ever removed.
    identity: Identity,
}

impl Socket {
    /// Checks the directory and any file at `path`, binds, sets mode 0660 and, if given, the
    /// group `group`.
    pub(crate) fn bind(path: &Path, group: Option<u32>) -> Result<Self, SocketError> {
        let io_error = |action| {
            move |source| SocketError::Io {
                action,
                path: path.to_path_buf(),
                source,
            }
        };
        let dir = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .ok_or_else(|| SocketError::NoDirectory(path.to_path_buf()))?;
        prepare_directory(dir)?;
        replace_stale(path)?;

        let listener = UnixListener::bind(path).map_err(io_error("bind"))?;
        files::give_to(path, group)?;
        listener
            .set_nonblocking(true)
            .map_err(io_error("set non-blocking mode on"))?;
        let identity = fs::symlink_metadata(path)
            .map(|meta| files::identity(&meta))
            .map_err(io_error("inspect"))?;
        Ok(Self {
            listener,
            path: path.to_path_buf(),
            identity,
        })
    }

    /// Stops listening: removes the socket file if it is still ours, then closes the listening
    /// socket, so a client that tries to connect from now on fails at once.
    fn close(self) {
        self.remove_if_ours();
        // Dropping `self` closes the listening socket; anything left in its backlog is reset.
    }

    fn remove_if_ours(&self) {
        // Another instance may have replaced the file meanwhile.
        let ours = fs::symlink_metadata(&self.path)
            .is_ok_and(|meta| files::identity(&meta) == self.identity);
        if ours {
            if let Err(error) = fs::remove_file(&self.path) {
                tracing::warn!(path = %self.path.display(), %error, "could not remove the socket");
            }
        }
    }
}

/// What happened in the accept loop, for the service to count and log.
pub(crate) enum ServerEvent<'a> {
    /// A connection was admitted and its thread started.
    Accepted,
    /// A connection was refused because `open` were already served.
    Busy { open: usize },
    /// `accept` failed.
    AcceptFailed(&'a io::Error),
    /// An admitted connection could not be given a thread.
    SpawnFailed(&'a io::Error),
}

/// What differs between the sockets: who gets in, and what is done with a connection.
pub(crate) trait Service: Send + Sync + 'static {
    /// Whether to serve this peer. Called before a byte is read; a refusal should be counted and logged here.
    fn admit(&self, peer: &io::Result<Peer>) -> bool;
    /// Counts and logs what the accept loop saw.
    fn note(&self, event: ServerEvent<'_>);
    /// Serves one admitted connection, on its own thread, until it ends.
    fn serve(&self, stream: UnixStream, peer: Peer);
    /// Called once at stop, after the socket stopped listening and before the connections are
    /// closed and joined: a service can bound how long its connections may still run.
    fn stopping(&self) {}
}

/// Serves a [`Socket`] with a [`Service`]. Stop it with [`Server::stop`]; dropping it stops it
/// too.
#[derive(Debug)]
pub(crate) struct Server {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    name: &'static str,
}

impl Server {
    /// Starts the accept thread, named `name`. At most `max_connections` are served at once.
    pub(crate) fn start<S: Service>(
        socket: Socket,
        service: Arc<S>,
        max_connections: usize,
        name: &'static str,
    ) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let accept = AcceptLoop {
            socket: Some(socket),
            service,
            max_connections,
            name,
            stop: Arc::clone(&stop),
            connections: Vec::new(),
        };
        let thread = thread::Builder::new()
            .name(format!("{name}-accept"))
            .spawn(move || accept.run())?;
        Ok(Self {
            stop,
            thread: Some(thread),
            name,
        })
    }

    /// Stops listening (the socket file is removed first), then closes every connection and
    /// waits for their threads. Once this returns, no thread of the server holds the service.
    pub(crate) fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                tracing::error!(server = self.name, "an accept thread panicked");
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

/// An open connection: a handle to close it, and the thread serving it.
struct Connection {
    stream: UnixStream,
    thread: JoinHandle<()>,
}

struct AcceptLoop<S> {
    /// `None` once the loop has stopped listening.
    socket: Option<Socket>,
    service: Arc<S>,
    max_connections: usize,
    name: &'static str,
    stop: Arc<AtomicBool>,
    connections: Vec<Connection>,
}

impl<S: Service> AcceptLoop<S> {
    fn run(mut self) {
        while !self.stop.load(Ordering::Acquire) {
            self.reap_finished();
            let Some(socket) = &self.socket else {
                break;
            };
            match socket.listener.accept() {
                Ok((stream, _)) => self.admit(stream),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    // Out of file descriptors, for instance: wait rather than spin.
                    self.service.note(ServerEvent::AcceptFailed(&error));
                    thread::sleep(ACCEPT_POLL);
                }
            }
        }
        // Stop listening first. A client reconnects as soon as its connection closes; if the
        // socket were still open then, the kernel would queue it where nobody accepts, and its
        // next event would be lost when the socket closes.
        if let Some(socket) = self.socket.take() {
            socket.close();
        }
        self.service.stopping();
        self.close_all();
    }

    fn admit(&mut self, stream: UnixStream) {
        // Checked first: a refused peer gets neither a thread nor a single byte read.
        let peer = files::peer(&stream);
        let admitted = self.service.admit(&peer);
        let (true, Ok(peer)) = (admitted, peer) else {
            return;
        };
        if self.connections.len() >= self.max_connections {
            self.service.note(ServerEvent::Busy {
                open: self.connections.len(),
            });
            return;
        }
        match self.spawn_connection(stream, peer) {
            Ok(()) => self.service.note(ServerEvent::Accepted),
            Err(error) => self.service.note(ServerEvent::SpawnFailed(&error)),
        }
    }

    fn spawn_connection(&mut self, stream: UnixStream, peer: Peer) -> io::Result<()> {
        // Windows passes the non-blocking mode to accepted sockets. Linux does not.
        stream.set_nonblocking(false)?;
        let handle = stream.try_clone()?;
        let service = Arc::clone(&self.service);
        let thread = thread::Builder::new()
            .name(format!("{}-conn", self.name))
            .spawn(move || service.serve(stream, peer))?;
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
        self.join_all(finished);
    }

    fn close_all(&mut self) {
        for connection in &self.connections {
            // Ends the blocking read of the connection's thread.
            let _ = connection.stream.shutdown(Shutdown::Both);
        }
        let open = std::mem::take(&mut self.connections);
        self.join_all(open);
    }

    fn join_all(&self, connections: Vec<Connection>) {
        for connection in connections {
            if connection.thread.join().is_err() {
                tracing::error!(server = self.name, "a connection thread panicked");
            }
        }
    }
}

/// Removes a stale socket at `path`; refuses a live one or any other file.
fn replace_stale(path: &Path) -> Result<(), SocketError> {
    let io_error = |action| {
        move |source| SocketError::Io {
            action,
            path: path.to_path_buf(),
            source,
        }
    };
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(io_error("inspect")(source)),
        Ok(meta) if !files::is_socket(&meta) => Err(SocketError::NotASocket(path.to_path_buf())),
        Ok(_) => match UnixStream::connect(path) {
            Ok(_) => Err(SocketError::AlreadyRunning(path.to_path_buf())),
            // Nobody listens: a crashed instance left it behind.
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                tracing::info!(path = %path.display(), "removing a stale socket");
                fs::remove_file(path).map_err(io_error("remove the stale socket"))
            }
            Err(source) => Err(io_error("probe the existing socket")(source)),
        },
    }
}
