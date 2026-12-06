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

use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use nix::errno::Errno;
use nix::sys::socket::sockopt::PeerCredentials;
use nix::sys::socket::{UnixCredentials, getsockopt};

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
    /// Something other than a socket exists at the socket path.
    #[error("{0} exists and is not a socket; refusing to replace it")]
    NotASocket(PathBuf),
    /// Another process accepts connections on the socket path.
    #[error("another process is already listening on {0}")]
    AlreadyRunning(PathBuf),
}

/// A bound socket, not yet served.
#[derive(Debug)]
pub(crate) struct Socket {
    listener: UnixListener,
    path: PathBuf,
    /// Device and inode of the socket file, so only our own file is ever removed.
    identity: (u64, u64),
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
        // Until these calls the socket has the umask's mode and our group; the 0750 directory
        // and the peer checks guard it meanwhile.
        fs::set_permissions(path, Permissions::from_mode(0o660))
            .map_err(io_error("set the mode of"))?;
        if let Some(gid) = group {
            std::os::unix::fs::chown(path, None, Some(gid))
                .map_err(io_error("set the group of"))?;
        }
        listener
            .set_nonblocking(true)
            .map_err(io_error("set non-blocking mode on"))?;
        let identity = fs::symlink_metadata(path)
            .map(|meta| (meta.dev(), meta.ino()))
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
            .is_ok_and(|meta| (meta.dev(), meta.ino()) == self.identity);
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
    /// Whether to serve a peer with these credentials. Called before a byte is read; a refusal
    /// should be counted and logged here.
    fn admit(&self, credentials: Result<UnixCredentials, Errno>) -> bool;
    /// Counts and logs what the accept loop saw.
    fn note(&self, event: ServerEvent<'_>);
    /// Serves one admitted connection, on its own thread, until it ends.
    fn serve(&self, stream: UnixStream, peer: UnixCredentials);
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
        let credentials = getsockopt(&stream, PeerCredentials);
        let admitted = self.service.admit(credentials);
        let (true, Ok(peer)) = (admitted, credentials) else {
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

    fn spawn_connection(&mut self, stream: UnixStream, peer: UnixCredentials) -> io::Result<()> {
        // Linux does not pass non-blocking mode to accepted sockets, but say so anyway.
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
        Ok(meta) if !meta.file_type().is_socket() => {
            Err(SocketError::NotASocket(path.to_path_buf()))
        }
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

/// Creates the directory with mode 0750 if missing; otherwise checks it without changing it.
fn prepare_directory(dir: &Path) -> Result<(), SocketError> {
    let io_error = |action| {
        move |source| SocketError::Io {
            action,
            path: dir.to_path_buf(),
            source,
        }
    };
    match DirBuilder::new().mode(0o750).create(dir) {
        Ok(()) => {
            // The umask may have removed bits; this directory is ours, so set them exactly.
            return fs::set_permissions(dir, Permissions::from_mode(0o750))
                .map_err(io_error("set the mode of"));
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(source) => return Err(io_error("create")(source)),
    }
    check_directory(dir)
}

/// Checks, without changing it, that `dir` is a real directory owned by this process's user,
/// that its group cannot write and others cannot enter: safe to create files in.
pub(crate) fn check_directory(dir: &Path) -> Result<(), SocketError> {
    let meta = fs::symlink_metadata(dir).map_err(|source| SocketError::Io {
        action: "inspect",
        path: dir.to_path_buf(),
        source,
    })?;
    if !meta.file_type().is_dir() {
        return Err(SocketError::NotADirectory(dir.to_path_buf()));
    }
    let expected = nix::unistd::geteuid().as_raw();
    if meta.uid() != expected {
        return Err(SocketError::DirectoryOwner {
            path: dir.to_path_buf(),
            owner: meta.uid(),
            expected,
        });
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o027 != 0 {
        return Err(SocketError::DirectoryTooOpen {
            path: dir.to_path_buf(),
            mode,
        });
    }
    Ok(())
}
