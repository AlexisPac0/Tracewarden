//! The local API, for `tracewarden` and the application (trust boundary 4, ADR 0010).
//!
//! The socket is prepared, served and removed by [`crate::socket`], like the sensor socket. It
//! gets mode 0660 and the configured group, so the kernel lets only root, our own user and the
//! group's members connect. Right after `accept`, before a byte is read, `tw-core` checks the
//! peer again with [`allowed`]: uid 0, the group as primary gid, or a member of the group in the
//! group database.
//!
//! A connection carries one request and one response, within [`DEADLINE`] in total, then
//! closes. A malformed request closes it without an answer; each kind of fault has its own
//! counter and a warning.

use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tw_api::{ApiError, Request, Response};
use tw_os::net::UnixStream;

use crate::socket::{Peer, Server, ServerEvent, Service, Socket, SocketError};

/// Most API connections served at once; more are refused and counted.
pub const MAX_CONNECTIONS: usize = 8;

/// How long a connection may take in total, from accept to the response sent, without the time that it takes to answer.
pub const DEADLINE: Duration = Duration::from_secs(2);

/// Who may use the API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Access {
    /// The group given to the socket file, so the kernel lets its members connect; `None`
    /// leaves the file in this process's group.
    pub socket_group: Option<u32>,
    /// The group checked against each peer by `tw-core` (see [`allowed`]).
    pub allowed_gid: u32,
}

impl Access {
    /// Root and the members of `gid`, with the socket in that group: the normal setting.
    #[must_use]
    pub fn group(gid: u32) -> Self {
        Self::new(Some(gid), gid)
    }

    /// The two settings apart, so tests can check the second without root.
    #[must_use]
    pub fn new(socket_group: Option<u32>, allowed_gid: u32) -> Self {
        Self {
            socket_group,
            allowed_gid,
        }
    }
}

/// The access rule: root, a peer whose primary gid is the group, or whose user the group
/// database lists as a member (`is_member`, called only if needed).
///
/// The database is not the peer's real set of groups: see ADR 0010. The socket's mode makes the
/// kernel check those first.
pub fn allowed(uid: u32, gid: u32, allowed_gid: u32, is_member: impl FnOnce() -> bool) -> bool {
    uid == 0 || gid == allowed_gid || is_member()
}

/// Why the API could not start. `tw-core` then runs without it (ADR 0010).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ApiStartError {
    /// The configured group is not in the group database.
    #[error("group {0:?} does not exist; create it, or set [api] group in the configuration")]
    NoSuchGroup(String),
    /// The group database could not be read.
    #[error("cannot look up group {group:?}: {source}")]
    GroupLookup {
        /// The configured group.
        group: String,
        /// The underlying error.
        source: io::Error,
    },
    /// The socket could not be set up.
    #[error("socket: {0}")]
    Socket(#[from] SocketError),
}

/// What the API server saw, since it started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApiCounts {
    /// Connections accepted.
    pub accepted: u64,
    /// Connections refused by the access rule, or whose credentials could not be read.
    pub refused_peer: u64,
    /// Connections refused because [`MAX_CONNECTIONS`] were already open.
    pub refused_busy: u64,
    /// Requests answered.
    pub served: u64,
    /// Connections closed for a missing or wrong preamble.
    pub bad_preamble: u64,
    /// Connections closed for a frame of length zero.
    pub empty: u64,
    /// Connections closed for a request larger than allowed.
    pub oversized: u64,
    /// Connections closed for a request cut short.
    pub truncated: u64,
    /// Connections closed for invalid JSON or an unknown request.
    pub invalid: u64,
    /// Connections closed at the [`DEADLINE`].
    pub timed_out: u64,
    /// Connections closed, and accepts failed, because of another I/O error.
    pub io_errors: u64,
}

impl ApiCounts {
    /// Connections closed for a malformed request: every reason but time and I/O.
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
    served: AtomicU64,
    bad_preamble: AtomicU64,
    empty: AtomicU64,
    oversized: AtomicU64,
    truncated: AtomicU64,
    invalid: AtomicU64,
    timed_out: AtomicU64,
    io_errors: AtomicU64,
}

/// Adds one. Relaxed: these are statistics, exact but not ordered with other memory.
fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

impl Counters {
    fn snapshot(&self) -> ApiCounts {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        ApiCounts {
            accepted: read(&self.accepted),
            refused_peer: read(&self.refused_peer),
            refused_busy: read(&self.refused_busy),
            served: read(&self.served),
            bad_preamble: read(&self.bad_preamble),
            empty: read(&self.empty),
            oversized: read(&self.oversized),
            truncated: read(&self.truncated),
            invalid: read(&self.invalid),
            timed_out: read(&self.timed_out),
            io_errors: read(&self.io_errors),
        }
    }

    fn fault(&self, error: &ApiError) -> &AtomicU64 {
        match error {
            ApiError::BadPreamble => &self.bad_preamble,
            ApiError::Empty => &self.empty,
            ApiError::Oversized => &self.oversized,
            ApiError::Truncated => &self.truncated,
            ApiError::Invalid(_) => &self.invalid,
            ApiError::Io(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                &self.timed_out
            }
            // `Io`, and any kind added later.
            _ => &self.io_errors,
        }
    }
}

/// Answers each request, given who asks: their user, which Windows does not say.
type AnswerFn = dyn Fn(Request, Option<u32>) -> Response + Send + Sync;

/// The running API server. Stop it with [`ApiServer::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct ApiServer {
    server: Server,
    counters: Arc<Counters>,
}

impl ApiServer {
    /// Prepares the socket at `path` for `access`, then answers each request with what
    /// `answer` returns.
    ///
    /// # Errors
    ///
    /// Fails if the directory or the socket path is unsafe or in use, if the socket cannot be
    /// given its group, or if a system call fails.
    pub fn start(
        path: &Path,
        access: Access,
        answer: impl Fn(Request, Option<u32>) -> Response + Send + Sync + 'static,
    ) -> Result<Self, SocketError> {
        let socket = Socket::bind(path, access.socket_group)?;
        let counters = Arc::new(Counters::default());
        let service = Arc::new(Api {
            allowed_gid: access.allowed_gid,
            answer: Box::new(answer),
            counters: Arc::clone(&counters),
        });
        let server =
            Server::start(socket, service, MAX_CONNECTIONS, "tw-api").map_err(|source| {
                SocketError::Io {
                    action: "start the API thread for",
                    path: path.to_path_buf(),
                    source,
                }
            })?;
        tracing::info!(
            path = %path.display(),
            allowed_gid = access.allowed_gid,
            "local API listening"
        );
        Ok(Self { server, counters })
    }

    /// As [`ApiServer::start`] for the group named `group`, which must exist. On Windows it is not used: the access list of the
    /// directory says who may connect.
    ///
    /// # Errors
    ///
    /// Fails if the group does not exist or cannot be looked up, or as [`ApiServer::start`].
    pub fn start_for_group(
        path: &Path,
        group: &str,
        answer: impl Fn(Request, Option<u32>) -> Response + Send + Sync + 'static,
    ) -> Result<Self, ApiStartError> {
        Ok(Self::start(path, groups::access(group)?, answer)?)
    }

    /// The counters so far.
    #[must_use]
    pub fn counts(&self) -> ApiCounts {
        self.counters.snapshot()
    }

    /// Stops listening (the socket file is removed first), then closes every connection and
    /// waits for their threads. Returns the final counters.
    pub fn stop(mut self) -> ApiCounts {
        self.server.stop();
        self.counters.snapshot()
    }
}

/// The API side of the socket.
struct Api {
    allowed_gid: u32,
    answer: Box<AnswerFn>,
    counters: Arc<Counters>,
}

impl Service for Api {
    fn admit(&self, peer: &io::Result<Peer>) -> bool {
        match peer {
            Ok(Peer { pid, uid, gid }) => {
                if allowed(*uid, *gid, self.allowed_gid, || {
                    groups::listed_member(*uid, self.allowed_gid)
                }) {
                    return true;
                }
                bump(&self.counters.refused_peer);
                tracing::warn!(
                    uid,
                    gid,
                    pid,
                    allowed_gid = self.allowed_gid,
                    "local API: refused a peer outside the group"
                );
                false
            }
            Err(error) => {
                bump(&self.counters.refused_peer);
                tracing::warn!(%error, "local API: refused a peer, unreadable credentials");
                false
            }
        }
    }

    fn note(&self, event: ServerEvent<'_>) {
        match event {
            ServerEvent::Accepted => bump(&self.counters.accepted),
            ServerEvent::Busy { open } => {
                bump(&self.counters.refused_busy);
                tracing::warn!(open, "local API: refused a connection, too many open");
            }
            ServerEvent::AcceptFailed(error) => {
                bump(&self.counters.io_errors);
                tracing::warn!(%error, "local API: accepting a connection failed");
            }
            ServerEvent::SpawnFailed(error) => {
                bump(&self.counters.io_errors);
                tracing::warn!(%error, "local API: could not serve a connection");
            }
        }
    }

    fn serve(&self, stream: UnixStream, peer: Peer) {
        let mut stream = Deadline {
            stream,
            at: Instant::now() + DEADLINE,
        };
        match self.answer(&mut stream, cfg!(unix).then_some(peer.uid)) {
            Ok(()) => bump(&self.counters.served),
            Err(error) => {
                bump(self.counters.fault(&error));
                tracing::warn!(%error, "local API: closed a connection");
            }
        }
        // Dropping the stream closes the connection.
    }
}

impl Api {
    fn answer(&self, stream: &mut Deadline, asker: Option<u32>) -> Result<(), ApiError> {
        let request = tw_api::read_request(stream)?;
        let left = stream.at.saturating_duration_since(Instant::now());
        let response = (self.answer)(request, asker);
        // What we took to answer is not the fault of whoever asks: cutting the network waits for `tw-act`.
        stream.at = Instant::now() + left;
        tw_api::write_response(stream, &response)
    }
}

/// A stream that fails every read and write once its deadline has passed, and never waits past
/// it: the whole exchange gets [`DEADLINE`], however the client spreads its bytes.
struct Deadline {
    stream: UnixStream,
    at: Instant,
}

impl Deadline {
    fn remaining(&self) -> io::Result<Duration> {
        let left = self.at.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        Ok(left)
    }
}

impl Read for Deadline {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.remaining()?;
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buf)
    }
}

impl Write for Deadline {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let left = self.remaining()?;
        self.stream.set_write_timeout(Some(left))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// The group database of Linux.
#[cfg(unix)]
mod groups {
    use nix::unistd::{Gid, Group, Uid, User};

    use super::{Access, ApiStartError};

    /// Root and the members of the group named `group`.
    pub(super) fn access(group: &str) -> Result<Access, ApiStartError> {
        match Group::from_name(group) {
            Ok(Some(found)) => Ok(Access::group(found.gid.as_raw())),
            Ok(None) => Err(ApiStartError::NoSuchGroup(group.to_owned())),
            Err(source) => Err(ApiStartError::GroupLookup {
                group: group.to_owned(),
                source: source.into(),
            }),
        }
    }

    /// Whether the group database lists the user `uid` as a member of `gid`. A failed lookup is
    /// logged and counts as no.
    pub(super) fn listed_member(uid: u32, gid: u32) -> bool {
        let user = match User::from_uid(Uid::from_raw(uid)) {
            Ok(Some(user)) => user,
            Ok(None) => return false,
            Err(error) => {
                tracing::warn!(%error, uid, "local API: user lookup failed");
                return false;
            }
        };
        match Group::from_gid(Gid::from_raw(gid)) {
            Ok(Some(group)) => group.mem.contains(&user.name),
            Ok(None) => false,
            Err(error) => {
                tracing::warn!(%error, gid, "local API: group lookup failed");
                false
            }
        }
    }
}

/// Windows asks its access lists before a peer gets here.
#[cfg(windows)]
mod groups {
    use super::{Access, ApiStartError};

    #[expect(clippy::unnecessary_wraps, reason = "it can fail on Linux")]
    pub(super) fn access(_: &str) -> Result<Access, ApiStartError> {
        Ok(Access::new(None, 0))
    }

    pub(super) fn listed_member(_: u32, _: u32) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::allowed;

    #[test]
    fn root_the_primary_group_and_listed_members_are_allowed() {
        let never = || -> bool { panic!("the database is only read when needed") };
        assert!(allowed(0, 0, 900, never));
        assert!(allowed(1000, 900, 900, never));
        assert!(allowed(1000, 1000, 900, || true));
        assert!(!allowed(1000, 1000, 900, || false));
        assert!(!allowed(1, 1, 0, || false), "gid 0 is not uid 0");
    }
}
