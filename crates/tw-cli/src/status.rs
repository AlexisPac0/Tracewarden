//! `tracewarden status` (TW-UI-001): asks `tw-core`'s local API (ADR 0010) and shows the
//! answer.
//!
//! Every way of not getting an answer has its own message, so the user knows what to fix:
//! `tw-core` not running, its API disabled (with the reason `tw-core` recorded), access denied
//! by the socket's mode or refused by `tw-core`, or no answer in time.
//!
//! Text that comes from `tw-core` or from the reason file is never printed raw: it is escaped
//! with [`tw_schema::escape`], so a hostile string cannot move the cursor or forge a line.

use std::fmt::{self, Write as _};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tw_api::{
    AlertStatus, AlertsStatus, ApiError, History, LastOpen, ListenerStatus, LoginsStatus,
    ProfileStatus, Request, Response, RuleStatus, RulesStatus, SensorConnection, ShownValue,
    Status, StoppedStatus, Story, WebStatus,
};
use tw_os::held;
use tw_os::net::UnixStream;
use tw_schema::alert::Value;
use tw_schema::escape::{Escaped, escaped, is_printable, quoted};

/// How long to wait for `tw-core`, for each of sending the request and reading the answer.
pub const TIMEOUT: Duration = Duration::from_secs(5);

/// The same for cutting the network: `tw-core` waits for `tw-act`, and on Windows that one starts a PowerShell.
const CUT_TIMEOUT: Duration = Duration::from_secs(15);

/// The same for stopping a program, whose family is looked for too.
const STOP_TIMEOUT: Duration = Duration::from_secs(30);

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
    /// `tw-core` did not answer in time.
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

/// What to do when the socket refuses us.
const WHO_MAY_ASK: &str = if cfg!(windows) {
    "run as an administrator, or run the installation again with `-User` and your name"
} else {
    "run as root or as a member of tw-core's API group (tracewarden by default)"
};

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
            Self::PermissionDenied { socket } => {
                write!(f, "permission denied on {}: {WHO_MAY_ASK}", path(socket))
            }
            Self::Refused => f.write_str(
                "tw-core refused the request: only root and members of its API group \
                 (tracewarden by default) may ask",
            ),
            Self::TimedOut => f.write_str("tw-core did not answer in time"),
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
    match ask(socket, &Request::Status)? {
        Response::Status(status) => Ok(*status),
        _ => Err(unknown_answer()),
    }
}

/// Asks `tw-core` at `socket` for the alerts and the activity of the last days.
///
/// # Errors
///
/// See [`StatusError`].
pub fn fetch_history(socket: &Path) -> Result<History, StatusError> {
    match ask(socket, &Request::History)? {
        Response::History(history) => Ok(history),
        _ => Err(unknown_answer()),
    }
}

/// Asks `tw-core` at `socket` to cut the network of this machine. Gives how it is then: see [`tw_api::NetworkStatus::state`].
///
/// # Errors
///
/// See [`StatusError`].
pub fn cut_network(socket: &Path) -> Result<String, StatusError> {
    match ask_for(socket, &Request::CutNetwork, CUT_TIMEOUT)? {
        Response::Network(state) => Ok(state),
        _ => Err(unknown_answer()),
    }
}

/// Has `tw-core` at `socket` stop the program that the alert `alert` is about, with what it started, and gives what was done (ADR 0061).
///
/// # Errors
///
/// See [`StatusError`].
pub fn stop(socket: &Path, alert: u64) -> Result<StoppedStatus, StatusError> {
    match ask_for(socket, &Request::Stop(alert), STOP_TIMEOUT)? {
        Response::Stopped(done) => Ok(done),
        _ => Err(unknown_answer()),
    }
}

/// Asks the `tw-core` behind `socket` for the story of the alert `alert`: `None` if it has none (any more).
///
/// # Errors
///
/// As [`fetch`].
pub fn story(socket: &Path, alert: u64) -> Result<Option<Story>, StatusError> {
    match ask(socket, &Request::Story(alert))? {
        Response::Story(story) => Ok(story.map(|story| *story)),
        _ => Err(unknown_answer()),
    }
}

fn unknown_answer() -> StatusError {
    StatusError::Answered("an answer of an unknown kind".to_owned())
}

/// Sends `request` and reads the answer, unless it is an error.
fn ask(socket: &Path, request: &Request) -> Result<Response, StatusError> {
    ask_for(socket, request, TIMEOUT)
}

/// The same, for no longer than `patience`.
fn ask_for(socket: &Path, request: &Request, patience: Duration) -> Result<Response, StatusError> {
    let io_error = |source| StatusError::Io {
        socket: socket.to_path_buf(),
        source,
    };
    let mut stream = match UnixStream::connect(socket) {
        Ok(stream) => stream,
        Err(error) => return Err(connect_error(socket, error)),
    };
    stream.set_read_timeout(Some(patience)).map_err(io_error)?;
    stream.set_write_timeout(Some(patience)).map_err(io_error)?;
    let exchange = tw_api::write_request(&mut stream, request)
        .and_then(|()| tw_api::read_response(&mut stream));
    match exchange {
        Ok(Response::Error(message)) => Err(StatusError::Answered(message)),
        Ok(answer) => Ok(answer),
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

/// The reason `tw-core` recorded next to the socket, escaped; `None` if there is none, or if the
/// `tw-core` that wrote it is gone.
fn disabled_reason(socket: &Path) -> Option<String> {
    let most = tw_api::MAX_DISABLED_REASON_BYTES as u64;
    let bytes = held::read(&tw_api::disabled_marker(socket), most)?;
    let reason = escaped(bytes.trim_ascii()).to_string();
    Some(if reason.is_empty() {
        "no reason recorded".to_owned()
    } else {
        reason
    })
}

/// The status as indented JSON, ending with a newline.
#[must_use]
pub fn render_json(status: &Status) -> String {
    to_json(status)
}

/// Anything as indented JSON that is safe to print, ending with a newline.
pub(crate) fn to_json(value: &impl serde::Serialize) -> String {
    match serde_json::to_string_pretty(value) {
        Ok(json) => ascii_escapes(&json) + "\n",
        Err(error) => serde_json::json!({ "error": error.to_string() }).to_string() + "\n",
    }
}

/// `json` with every character that is not printable written `\uXXXX`, the same JSON to a
/// parser. serde_json only escapes ASCII control characters: C1 codes and bidirectional
/// controls would reach a terminal raw. Outside strings, JSON holds only ASCII.
fn ascii_escapes(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c == '\n' || is_printable(c) {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                // Writing to a `String` cannot fail.
                let _ = write!(out, "\\u{unit:04x}");
            }
        }
    }
    out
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
    writeln!(out, "logins    {}", logins(&status.logins))?;
    writeln!(out, "web       {}", web(&status.web))?;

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
    writeln!(out, "          last open: {}", last_open(journal.last_open))?;
    writeln!(out, "profile   {}", profile(&status.profile))?;
    write_rules(out, &status.rules)?;
    writeln!(out, "bans      {}", crate::bans::summary(&status.bans))?;
    writeln!(out, "pauses    {}", crate::pauses::summary(&status.pauses))?;
    if let Some(network) = crate::internet::summary(&status.network) {
        writeln!(out, "network   {network}")?;
    }
    writeln!(
        out,
        "approved  {}",
        crate::approve::summary(&status.approvals)
    )?;
    writeln!(
        out,
        "devices   {}",
        crate::devices::summary(&status.devices)
    )?;
    write_alerts(out, &status.alerts)
}

/// `server, 10 rules changed; see …`.
fn profile(profile: &ProfileStatus) -> String {
    if profile.name.is_empty() {
        return "not known".to_owned();
    }
    let changed = profile.changes.len() as u64 + profile.changes_more;
    let changed = match changed {
        0 => "each rule as its file says".to_owned(),
        _ => format!("{} more or less serious", plural(changed, "rule", "rules")),
    };
    let unknown = match profile.unknown.len() {
        0 => String::new(),
        _ => "; [severity] NAMES RULES THAT ARE NOT LOADED".to_owned(),
    };
    format!(
        "{}, {changed}{unknown}; see `tracewarden profile`",
        escape(&profile.name)
    )
}

fn write_rules(out: &mut String, rules: &RulesStatus) -> fmt::Result {
    let refused = rules.refused.len() as u64 + rules.refused_more;
    writeln!(out, "rules     {} loaded, {refused} refused", rules.loaded)?;
    for refused in &rules.refused {
        writeln!(
            out,
            "            refused {}: {}",
            for_reading(escaped(refused.file.as_bytes())),
            escape(&refused.reason)
        )?;
    }
    write_more(out, rules.refused_more, "refused")?;
    for rule in &rules.rules {
        writeln!(
            out,
            "            {} ({}): {}, {} held back, {} tracked",
            escape(&rule.id),
            escaped(&rule.sha256).at_most(12),
            plural(rule.alerts, "alert", "alerts"),
            rule.held_back,
            plural(rule.keys, "key", "keys"),
        )?;
        if let Some(line) = left_out(rule) {
            writeln!(out, "                {line}")?;
        }
    }
    write_more(out, rules.rules_more, "loaded")
}

fn write_more(out: &mut String, more: u64, what: &str) -> fmt::Result {
    if more > 0 {
        writeln!(out, "            and {more} more {what}")?;
    }
    Ok(())
}

/// What a rule could not take into account; `None` if nothing.
fn left_out(rule: &RuleStatus) -> Option<String> {
    let parts: Vec<String> = [
        (rule.ahead, "events ahead of the clock"),
        (rule.too_old, "events too old"),
        (rule.late, "events too late"),
        (rule.evicted, "keys dropped for lack of room"),
        (rule.clock_reset, "keys reset by a clock that stepped back"),
    ]
    .iter()
    .filter(|(count, _)| *count > 0)
    .map(|(count, what)| format!("{count} {what}"))
    .collect();
    (!parts.is_empty()).then(|| format!("missed: {}", parts.join(", ")))
}

fn write_alerts(out: &mut String, alerts: &AlertsStatus) -> fmt::Result {
    writeln!(
        out,
        "alerts    {} written, {} pending, {} lost",
        alerts.written, alerts.pending, alerts.lost
    )?;
    for alert in &alerts.latest {
        out.push_str(&alert_lines(alert, "            "));
    }
    Ok(())
}

/// An alert in one line, or two if it has details, each after `indent`.
pub(crate) fn alert_lines(alert: &AlertStatus, indent: &str) -> String {
    let mut out = format!(
        "{indent}#{} {} {} {} {}\n",
        alert.seq,
        alert.time,
        escape(&alert.severity),
        escape(&alert.feature),
        escape(&alert.title)
    );
    let detail = alert_detail(alert);
    if !detail.is_empty() {
        // Writing to a `String` cannot fail.
        let _ = writeln!(out, "{indent}    {detail}");
    }
    out
}

/// What an alert is about, in one line: `target.source_ip 203.0.113.7, 5 events, again;
/// target.user "root", "admin" and 3 more`.
pub(crate) fn alert_detail(alert: &AlertStatus) -> String {
    let mut parts: Vec<String> = Vec::new();
    let named = |part: &ShownValue| format!("{} {}", escape(&part.field), value(part));
    parts.extend(alert.key.iter().map(named));
    match (alert.count, alert.note.is_empty()) {
        // One event, once: what it is about says it all.
        (Some(1), true) if !alert.repeat && !alert.key.is_empty() => {}
        (Some(count), true) => parts.push(plural(count, "event", "events")),
        (Some(count), false) => parts.push(format!("{count} {}", escape(&alert.note))),
        (None, false) => parts.push(escape(&alert.note)),
        (None, true) => {}
    }
    if alert.repeat {
        parts.push("again".to_owned());
    }
    let mut line = parts.join(", ");
    let mut field = None;
    for shown in &alert.values {
        // The field is named once for the values that follow each other.
        let same = field.replace(&shown.field) == Some(&shown.field);
        line.push_str(if same { ", " } else { "; " });
        line.push_str(&if same { value(shown) } else { named(shown) });
    }
    if alert.values_more > 0 {
        let more = plural(alert.values_more, "more value", "more values");
        let _ = write!(line, "; {more}");
    }
    line
}

/// A value, with text between quotes so it cannot pass for anything around it.
fn value(shown: &ShownValue) -> String {
    let cut = if shown.cut { "…" } else { "" };
    match &shown.value {
        Value::Absent => "absent".to_owned(),
        Value::Text(text) => format!("{}{cut}", quoted(text.as_bytes())),
        Value::Integer(number) => number.to_string(),
        Value::Ip(ip) => ip.to_string(),
        Value::Ipv6Network(network) => format!("{network}/64"),
    }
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

fn web(counts: &WebStatus) -> String {
    format!(
        "{} read, {} kept, {} held back, {} unreadable",
        plural(counts.requests, "request", "requests"),
        counts.kept,
        counts.held_back,
        plural(counts.unreadable, "line", "lines"),
    )
}

fn logins(counts: &LoginsStatus) -> String {
    format!(
        "{} read, {} ignored, {} refused{}",
        plural(counts.attempts, "attempt", "attempts"),
        plural(counts.ignored, "other record", "other records"),
        counts.untrusted + counts.malformed,
        detail(&[
            (counts.untrusted, "untrusted"),
            (counts.malformed, "malformed")
        ]),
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

pub(crate) fn plural(count: u64, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

fn path(path: &Path) -> String {
    for_reading(escaped(path.as_os_str().as_encoded_bytes()))
}

/// `text`, safe to print.
pub(crate) fn escape(text: &str) -> String {
    for_reading(escaped(text))
}

/// On Windows, paths and commands are full of backslashes, and have to be the right ones when they are copied.
fn for_reading(text: Escaped<'_>) -> String {
    if cfg!(windows) {
        text.with_plain_backslashes().to_string()
    } else {
        text.to_string()
    }
}
