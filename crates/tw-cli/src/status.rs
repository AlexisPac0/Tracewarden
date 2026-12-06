//! `tracewarden status` (TW-UI-001): asks `tw-core`'s local API (ADR 0010) and shows the
//! answer.
//!
//! Every way of not getting an answer has its own message, so the user knows what to fix:
//! `tw-core` not running, its API disabled (with the reason `tw-core` recorded), access denied
//! by the socket's mode or refused by `tw-core`, or no answer in time.
//!
//! Text that comes from `tw-core` or from the reason file is never printed raw: control
//! characters are escaped, so a hostile string cannot move the cursor or forge a line.

use std::fmt::{self, Write as _};
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tw_api::{ApiError, LastOpen, ListenerStatus, Request, Response, SensorConnection, Status};

/// How long to wait for `tw-core`, for each of sending the request and reading the answer.
pub const TIMEOUT: Duration = Duration::from_secs(5);

/// Why no status could be shown. Every message is one line, safe to print.
#[derive(Debug)]
#[non_exhaustive]
pub enum StatusError {
    /// No socket at the path, or a socket nobody listens on.
    NotRunning {
        /// The socket path.
        socket: PathBuf,
        /// Whether a stale socket file was found.
        stale: bool,
    },
    /// `tw-core` runs without its local API, for the recorded reason.
    Disabled {
        /// What `tw-core` wrote in the reason file, escaped.
        reason: String,
    },
    /// The socket's mode does not let this user connect.
    PermissionDenied {
        /// The socket path.
        socket: PathBuf,
    },
    /// `tw-core` closed the connection without answering: it refused this user.
    Refused,
    /// `tw-core` did not answer within [`TIMEOUT`].
    TimedOut,
    /// `tw-core` answered with an error.
    Answered(String),
    /// The answer could not be read as a status.
    BadAnswer(ApiError),
    /// Another system error.
    Io {
        /// The socket path.
        socket: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
}

impl fmt::Display for StatusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRunning {
                socket,
                stale: false,
            } => write!(
                f,
                "tw-core is not running: no socket at {} (another path? use --socket)",
                path(socket)
            ),
            Self::NotRunning {
                socket,
                stale: true,
            } => write!(
                f,
                "tw-core is not running: nothing listens on {}",
                path(socket)
            ),
            Self::Disabled { reason } => write!(
                f,
                "tw-core runs, but its local API is disabled: {reason} (see the tw-core log)"
            ),
            Self::PermissionDenied { socket } => write!(
                f,
                "permission denied on {}: run as root or as a member of tw-core's API group \
                 (tracewarden by default)",
                path(socket)
            ),
            Self::Refused => f.write_str(
                "tw-core refused the request: only root and members of its API group \
                 (tracewarden by default) may ask",
            ),
            Self::TimedOut => write!(
                f,
                "tw-core did not answer within {} seconds",
                TIMEOUT.as_secs()
            ),
            Self::Answered(message) => {
                write!(f, "tw-core answered with an error: {}", escape(message))
            }
            Self::BadAnswer(error) => write!(
                f,
                "tw-core sent an answer this tracewarden cannot read: {}",
                escape(&error.to_string())
            ),
            Self::Io { socket, source } => write!(
                f,
                "cannot talk to tw-core at {}: {}",
                path(socket),
                escape(&source.to_string())
            ),
        }
    }
}

impl std::error::Error for StatusError {}

/// Asks `tw-core` at `socket` for its status.
///
/// # Errors
///
/// See [`StatusError`].
pub fn fetch(socket: &Path) -> Result<Status, StatusError> {
    let io_error = |source| StatusError::Io {
        socket: socket.to_path_buf(),
        source,
    };
    let mut stream = match UnixStream::connect(socket) {
        Ok(stream) => stream,
        Err(error) => return Err(connect_error(socket, error)),
    };
    stream.set_read_timeout(Some(TIMEOUT)).map_err(io_error)?;
    stream.set_write_timeout(Some(TIMEOUT)).map_err(io_error)?;
    let exchange = tw_api::write_request(&mut stream, &Request::Status)
        .and_then(|()| tw_api::read_response(&mut stream));
    match exchange {
        Ok(Response::Status(status)) => Ok(*status),
        Ok(Response::Error(message)) => Err(StatusError::Answered(message)),
        Ok(_) => Err(StatusError::Answered(
            "an answer of an unknown kind".to_owned(),
        )),
        Err(ApiError::NoAnswer) => Err(StatusError::Refused),
        Err(ApiError::Io(error)) => Err(match error.kind() {
            // Closed by tw-core before it read our request.
            io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe => StatusError::Refused,
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => StatusError::TimedOut,
            _ => io_error(error),
        }),
        Err(error) => Err(StatusError::BadAnswer(error)),
    }
}

fn connect_error(socket: &Path, error: io::Error) -> StatusError {
    match error.kind() {
        io::ErrorKind::NotFound => match disabled_reason(socket) {
            Some(reason) => StatusError::Disabled { reason },
            None => StatusError::NotRunning {
                socket: socket.to_path_buf(),
                stale: false,
            },
        },
        io::ErrorKind::ConnectionRefused => StatusError::NotRunning {
            socket: socket.to_path_buf(),
            stale: true,
        },
        io::ErrorKind::PermissionDenied => StatusError::PermissionDenied {
            socket: socket.to_path_buf(),
        },
        _ => StatusError::Io {
            socket: socket.to_path_buf(),
            source: error,
        },
    }
}

/// The reason `tw-core` recorded next to the socket, escaped; `None` if there is none.
fn disabled_reason(socket: &Path) -> Option<String> {
    let file = File::open(tw_api::disabled_marker(socket)).ok()?;
    let mut bytes = Vec::new();
    file.take(tw_api::MAX_DISABLED_REASON_BYTES as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let reason = escape(text.trim());
    Some(if reason.is_empty() {
        "no reason recorded".to_owned()
    } else {
        reason
    })
}

/// The status as indented JSON, ending with a newline.
#[must_use]
pub fn render_json(status: &Status) -> String {
    // serde_json escapes control characters in strings itself.
    match serde_json::to_string_pretty(status) {
        Ok(json) => json + "\n",
        Err(error) => serde_json::json!({ "error": error.to_string() }).to_string() + "\n",
    }
}

/// The status in a few aligned lines, ending with a newline.
#[must_use]
pub fn render_text(status: &Status) -> String {
    let mut out = String::new();
    // Writing to a `String` cannot fail.
    let _ = write_text(&mut out, status);
    out
}

fn write_text(out: &mut String, status: &Status) -> fmt::Result {
    writeln!(
        out,
        "tw-core   {}, up {}, since {}",
        escape(&status.version),
        uptime(status.uptime_secs),
        status.started_at
    )?;
    writeln!(out, "sensor    {}", sensors(&status.sensor.connections))?;

    let bus = &status.bus;
    writeln!(
        out,
        "bus       {} published, {} delivered, {} dropped",
        bus.published, bus.delivered, bus.dropped
    )?;
    for subscriber in &bus.subscribers {
        writeln!(
            out,
            "            {}: {} delivered, {} dropped",
            escape(&subscriber.name),
            subscriber.delivered,
            subscriber.dropped
        )?;
    }
    writeln!(out, "listener  {}", listener(&status.listener))?;

    let journal = &status.journal;
    let segments = plural(journal.segments, "segment", "segments");
    match &journal.head {
        Some(head) => writeln!(
            out,
            "journal   head #{} {}, {segments}",
            head.seq,
            escape(&head.hash)
        )?,
        None => writeln!(out, "journal   empty, {segments}")?,
    }
    writeln!(out, "          last open: {}", last_open(journal.last_open))
}

fn uptime(secs: u64) -> String {
    let (days, hours, minutes, seconds) = (
        secs / 86_400,
        secs % 86_400 / 3600,
        secs % 3600 / 60,
        secs % 60,
    );
    if days > 0 {
        format!("{days}d {hours}h {minutes:02}m {seconds:02}s")
    } else if hours > 0 {
        format!("{hours}h {minutes:02}m {seconds:02}s")
    } else if minutes > 0 {
        format!("{minutes}m {seconds:02}s")
    } else {
        format!("{seconds}s")
    }
}

fn sensors(connections: &[SensorConnection]) -> String {
    let each = |connection: &SensorConnection| {
        format!("pid {} since {}", connection.pid, connection.since)
    };
    match connections {
        [] => "not connected".to_owned(),
        [one] => format!("connected: {}", each(one)),
        many => format!(
            "{} connected: {}",
            many.len(),
            many.iter().map(each).collect::<Vec<_>>().join(", ")
        ),
    }
}

fn listener(counts: &ListenerStatus) -> String {
    let refused = counts.refused_peer + counts.refused_busy;
    let faults = [
        (counts.bad_preamble, "bad preamble"),
        (counts.empty, "empty"),
        (counts.oversized, "oversized"),
        (counts.truncated, "truncated"),
        (counts.invalid, "invalid"),
        (counts.io_errors, "I/O"),
        (counts.cut_at_shutdown, "cut at shutdown"),
    ];
    let fault_total: u64 = faults.iter().map(|(count, _)| count).sum();
    format!(
        "{} accepted, {refused} refused{}, {} events, {}{}",
        counts.accepted,
        detail(&[(counts.refused_peer, "peer"), (counts.refused_busy, "busy")]),
        counts.events,
        plural(fault_total, "fault", "faults"),
        detail(&faults),
    )
}

/// ` (2 peer, 1 busy)` for the counts that are not zero; nothing if all are.
fn detail(counts: &[(u64, &str)]) -> String {
    let parts: Vec<String> = counts
        .iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, what)| format!("{count} {what}"))
        .collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    }
}

fn last_open(last: LastOpen) -> String {
    let crashes = |n: u32| plural(u64::from(n), "crash cut", "crashes cut");
    match last {
        LastOpen::Clean => "clean".to_owned(),
        LastOpen::CrashCut { crashes: n } => crashes(n),
        LastOpen::Quarantined { crashes: 0 } => "tampering found, old chain quarantined".to_owned(),
        LastOpen::Quarantined { crashes: n } => {
            format!("tampering found, old chain quarantined, {}", crashes(n))
        }
        _ => "a state this tracewarden does not know".to_owned(),
    }
}

fn plural(count: u64, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

fn path(path: &Path) -> String {
    escape(&path.to_string_lossy())
}

/// `text` with every control character escaped, such as `\u{1b}` or `\n`.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() {
            out.extend(c.escape_debug());
        } else {
            out.push(c);
        }
    }
    out
}
