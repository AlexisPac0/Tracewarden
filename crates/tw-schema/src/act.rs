//! What `tw-core` asks of `tw-act`, and what it answers (ADR 0030).
//!
//! `tw-act` connects to a socket of `tw-core` and sends [`PREAMBLE`]. Then `tw-core` sends an [`Ask`] in each frame, and `tw-act`
//! one [`Answer`] to each, in the frames of [`crate::framing`].

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

use crate::framing::{self, FrameError};
use crate::{FilePath, JsonError, Timestamp};

/// First bytes of a connection: `TWACTOR` and the version of this protocol, 1.
pub const PREAMBLE: [u8; 8] = *b"TWACTOR\x01";

/// Longest JSON of a message: a path of 4096 bytes, each written in six, and the rest.
pub const MAX_BYTES: usize = 32 * 1024;

/// A request: look at a process, and pause it, or end it on Windows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    /// Given back in the answer.
    pub id: u64,
    /// The process.
    pub pid: u32,
    /// When it was seen at work: a process that started later is another one.
    pub seen: Timestamp,
    /// Why it is this one.
    pub role: Role,
    /// Whether to do nothing but say what would be done.
    pub simulate: bool,
}

/// What a process has to do with files turned to noise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// It wrote them.
    Writer,
    /// It started those that did.
    Parent,
}

impl Role {
    /// Its name, as in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Writer => "writer",
            Self::Parent => "parent",
        }
    }
}

/// The answer to an [`Ask`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    /// The one of the request.
    pub id: u64,
    /// What was done.
    pub outcome: Outcome,
    /// The process, if it was still there.
    pub process: Option<Seen>,
}

/// A process, as `tw-act` saw it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seen {
    /// Who runs it.
    pub uid: u32,
    /// Its program.
    pub exe: FilePath,
}

/// What `tw-act` did, or why it did not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The process is paused.
    Paused,
    /// It would have been.
    WouldPause,
    /// The process was ended: Windows cannot pause one (ADR 0035).
    Ended,
    /// It would have been.
    WouldEnd,
    /// It is gone already.
    Gone,
    /// Another process has its number now.
    Another,
    /// Spared: it is not in a session of a user.
    System,
    /// Spared: a session, or Tracewarden, lives by it.
    Vital,
    /// Spared: it is part of the desktop, and wrote nothing itself.
    Desktop,
    /// Spared: too many were stopped in the last minute.
    TooMany,
    /// The system refused.
    Failed,
}

impl Outcome {
    /// In a few words, for people.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::Paused => "paused",
            Self::WouldPause => "would have been paused",
            Self::Ended => "ended",
            Self::WouldEnd => "would have been ended",
            Self::Gone => "already gone",
            Self::Another => "already gone, and its number given to another process",
            Self::System => "spared: a service of the system",
            Self::Vital => "spared: the session or Tracewarden lives by it",
            Self::Desktop => "spared: it is part of the desktop",
            Self::TooMany => "spared: too many in the last minute",
            Self::Failed => "the system refused",
        }
    }
}

/// Writes one message as a frame.
///
/// # Errors
///
/// Fails if writing fails, or if the message is longer than [`MAX_BYTES`].
pub fn write<T: Serialize>(writer: &mut impl Write, message: &T) -> Result<(), FrameError> {
    let json =
        serde_json::to_vec(message).map_err(|error| FrameError::Invalid(JsonError(error)))?;
    writer.write_all(&framing::encode_payload(&json, MAX_BYTES)?)?;
    Ok(())
}

/// Reads the next message; `None` at a clean end of stream.
///
/// # Errors
///
/// As [`framing::read_payload`], and [`FrameError::Invalid`] for what is not such a message.
pub fn read<T: for<'de> Deserialize<'de>>(reader: &mut impl Read) -> Result<Option<T>, FrameError> {
    let Some(json) = framing::read_payload(reader, MAX_BYTES)? else {
        return Ok(None);
    };
    serde_json::from_slice(&json)
        .map(Some)
        .map_err(|error| FrameError::Invalid(JsonError(error)))
}
