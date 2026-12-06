//! `tw-api`: the format of `tw-core`'s local API (ADR 0010), shared by `tw-core` and the
//! interfaces that talk to it.
//!
//! A connection carries one exchange. The client sends [`PREAMBLE`] and one request frame;
//! `tw-core` answers with one response frame and closes. A frame is a `u32` length,
//! little-endian, then JSON, the same frames as the sensor socket: the length is checked before
//! anything is allocated, through `tw_schema::framing`.
//!
//! Requests are decoded strictly, since `tw-core` reads them from local users: one known form,
//! unknown fields refused. Responses accept fields they do not know, so an older client still
//! reads a newer `tw-core`.
//!
//! ```
//! use std::io::Cursor;
//! use tw_api::{Request, Response};
//!
//! let mut sent = Vec::new();
//! tw_api::write_request(&mut sent, &Request::Status)?;
//! assert_eq!(tw_api::read_request(&mut Cursor::new(sent))?, Request::Status);
//!
//! let mut answer = Vec::new();
//! tw_api::write_response(&mut answer, &Response::Error("not yet".to_owned()))?;
//! assert_eq!(
//!     tw_api::read_response(&mut Cursor::new(answer))?,
//!     Response::Error("not yet".to_owned())
//! );
//! # Ok::<(), tw_api::ApiError>(())
//! ```

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tw_schema::framing::{self, FrameError};
use tw_schema::{JsonError, Timestamp};

/// First bytes of every connection: `TWLOCAL` and the protocol version, 1.
pub const PREAMBLE: [u8; 8] = *b"TWLOCAL\x01";

/// Largest request accepted, in bytes of JSON.
pub const MAX_REQUEST_BYTES: usize = 4 * 1024;

/// Largest response accepted, in bytes of JSON.
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Default path of the API socket.
pub const DEFAULT_SOCKET: &str = "/run/tracewarden/api.sock";

/// Largest reason `tw-core` writes in the [`disabled_marker`]; readers read no more.
pub const MAX_DISABLED_REASON_BYTES: usize = 1024;

/// Where `tw-core` writes why its API is disabled, next to the socket `socket`: a short text
/// of at most [`MAX_DISABLED_REASON_BYTES`], present only while the API is disabled.
#[must_use]
pub fn disabled_marker(socket: &Path) -> PathBuf {
    let mut name = socket.as_os_str().to_owned();
    name.push(".disabled");
    PathBuf::from(name)
}

/// Why a request or response was refused. Messages never carry raw input, so they are safe to
/// log and to print.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ApiError {
    /// Reading or writing failed.
    #[error("I/O failed: {0}")]
    Io(#[from] io::Error),
    /// The connection did not start with [`PREAMBLE`].
    #[error("the connection did not start with the TWLOCAL1 preamble")]
    BadPreamble,
    /// A frame declared a length of zero.
    #[error("an empty frame")]
    Empty,
    /// A frame declared a length above its maximum.
    #[error("a frame larger than allowed")]
    Oversized,
    /// The stream ended inside, or before, the frame.
    #[error("the stream ended before a whole frame")]
    Truncated,
    /// The JSON is malformed or not a known request or response.
    #[error("invalid message: {0}")]
    Invalid(JsonError),
    /// The connection closed without a response: `tw-core` refused the client.
    #[error("the connection closed without an answer")]
    NoAnswer,
}

impl From<FrameError> for ApiError {
    fn from(error: FrameError) -> Self {
        match error {
            FrameError::Io(error) => Self::Io(error),
            FrameError::BadPreamble => Self::BadPreamble,
            FrameError::Empty => Self::Empty,
            FrameError::Oversized { .. } => Self::Oversized,
            FrameError::Invalid(error) => Self::Invalid(error),
            // `Truncated`, and any kind added later.
            _ => Self::Truncated,
        }
    }
}

/// What a client asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Request {
    /// The daemon's state: versions, counters, journal.
    Status,
}

/// The JSON form of a request: `{"request":"status"}`, nothing else.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestEnvelope {
    request: RequestKind,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RequestKind {
    Status,
}

/// What `tw-core` answers: `{"status":{...}}` or `{"error":"..."}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Response {
    /// The answer to [`Request::Status`]. Boxed: it is far larger than an error.
    Status(Box<Status>),
    /// The request was understood but could not be served.
    Error(String),
}

/// The daemon's state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// Version of `tw-core`.
    pub version: String,
    /// When `tw-core` started.
    pub started_at: Timestamp,
    /// Seconds since then.
    pub uptime_secs: u64,
    /// The sensor's connections.
    pub sensor: SensorStatus,
    /// The event bus.
    pub bus: BusStatus,
    /// The sensor socket's listener.
    pub listener: ListenerStatus,
    /// The event journal.
    pub journal: JournalStatus,
}

/// The sensor's connections; none means no sensor is connected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorStatus {
    /// Open connections, oldest first.
    pub connections: Vec<SensorConnection>,
}

/// One open sensor connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorConnection {
    /// The sensor's pid, as the kernel reported it at connect (0 if outside our pid namespace).
    pub pid: u32,
    /// When it connected.
    pub since: Timestamp,
}

/// Bus counters, totals and per subscriber.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusStatus {
    /// Events published.
    pub published: u64,
    /// Events placed in a subscriber's queue, summed over subscribers.
    pub delivered: u64,
    /// Events a subscriber missed, summed over subscribers.
    pub dropped: u64,
    /// Each subscriber.
    pub subscribers: Vec<SubscriberStatus>,
}

/// One bus subscriber's counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriberStatus {
    /// Its name.
    pub name: String,
    /// Events placed in its queue.
    pub delivered: u64,
    /// Events it missed.
    pub dropped: u64,
}

/// The sensor socket's counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerStatus {
    /// Connections accepted from the allowed uid.
    pub accepted: u64,
    /// Connections refused: another uid, or unreadable credentials.
    pub refused_peer: u64,
    /// Connections refused because too many were open.
    pub refused_busy: u64,
    /// Events decoded and published.
    pub events: u64,
    /// Connections the sensor closed cleanly.
    pub closed_clean: u64,
    /// Connections closed for a bad preamble.
    pub bad_preamble: u64,
    /// Connections closed for an empty frame.
    pub empty: u64,
    /// Connections closed for an oversized frame.
    pub oversized: u64,
    /// Connections closed for a truncated frame.
    pub truncated: u64,
    /// Connections closed for an invalid event.
    pub invalid: u64,
    /// Connections closed, and accepts failed, on an I/O error.
    pub io_errors: u64,
    /// Connections whose remaining frames were not all read when `tw-core` stopped. Absent
    /// from older `tw-core` versions, read as 0.
    #[serde(default)]
    pub cut_at_shutdown: u64,
}

/// The journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalStatus {
    /// The last record written, if any.
    pub head: Option<JournalHead>,
    /// Number of segment files.
    pub segments: u64,
    /// What `tw-core` found when it opened the journal.
    pub last_open: LastOpen,
}

/// The last record of the journal: what an anchor kept elsewhere records (ADR 0008).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalHead {
    /// Its sequence number.
    pub seq: u64,
    /// Its SHA-256 hash, in lowercase hexadecimal.
    pub hash: String,
}

/// What `tw-core` found when it opened the journal at start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
#[non_exhaustive]
pub enum LastOpen {
    /// Nothing to repair.
    Clean,
    /// Torn ends left by crashes were cut.
    CrashCut {
        /// How many.
        crashes: u32,
    },
    /// The newest segment was tampered with; the chain was quarantined and a new one started.
    Quarantined {
        /// Torn ends cut as well.
        crashes: u32,
    },
}

/// Sends [`PREAMBLE`] and `request`.
///
/// # Errors
///
/// Fails if writing fails.
pub fn write_request(writer: &mut impl Write, request: &Request) -> Result<(), ApiError> {
    let envelope = RequestEnvelope {
        request: match request {
            Request::Status => RequestKind::Status,
        },
    };
    let json = serde_json::to_vec(&envelope).map_err(|error| ApiError::Invalid(error.into()))?;
    let mut bytes = PREAMBLE.to_vec();
    bytes.extend(framing::encode_payload(&json, MAX_REQUEST_BYTES)?);
    writer.write_all(&bytes)?;
    Ok(())
}

/// Reads the preamble and one request, strictly.
///
/// # Errors
///
/// Each malformed input has its own [`ApiError`]; the connection must then be closed.
pub fn read_request(reader: &mut impl Read) -> Result<Request, ApiError> {
    framing::expect_preamble(reader, &PREAMBLE)?;
    let json = framing::read_payload(reader, MAX_REQUEST_BYTES)?.ok_or(ApiError::Truncated)?;
    let envelope: RequestEnvelope =
        serde_json::from_slice(&json).map_err(|error| ApiError::Invalid(error.into()))?;
    Ok(match envelope.request {
        RequestKind::Status => Request::Status,
    })
}

/// Sends `response`.
///
/// # Errors
///
/// Fails if writing fails, or if the response is larger than [`MAX_RESPONSE_BYTES`].
pub fn write_response(writer: &mut impl Write, response: &Response) -> Result<(), ApiError> {
    let json = serde_json::to_vec(response).map_err(|error| ApiError::Invalid(error.into()))?;
    writer.write_all(&framing::encode_payload(&json, MAX_RESPONSE_BYTES)?)?;
    Ok(())
}

/// Reads one response.
///
/// # Errors
///
/// [`ApiError::NoAnswer`] if the connection closes first; otherwise each malformed input has
/// its own [`ApiError`].
pub fn read_response(reader: &mut impl Read) -> Result<Response, ApiError> {
    let json = framing::read_payload(reader, MAX_RESPONSE_BYTES)?.ok_or(ApiError::NoAnswer)?;
    serde_json::from_slice(&json).map_err(|error| ApiError::Invalid(error.into()))
}
