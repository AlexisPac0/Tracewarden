//! What `tw-core` asks of `tw-act`, and what it answers (ADR 0030, ADR 0050, ADR 0051, ADR 0052, ADR 0061).
//!
//! `tw-act` connects to a socket of `tw-core` and sends [`PREAMBLE`]. Then `tw-core` sends a [`Request`] in each frame, and `tw-act`
//! one [`Reply`] to each, in the frames of [`crate::framing`].

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

use crate::framing::{self, FrameError};
use crate::{FilePath, JsonError, Timestamp};

/// First bytes of a connection: `TWACTOR` and the version of this protocol, 3.
pub const PREAMBLE: [u8; 8] = *b"TWACTOR\x03";

/// Longest JSON of a message: a path of 4096 bytes, each written in six, and the rest.
pub const MAX_BYTES: usize = 32 * 1024;

/// All that can be asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Request {
    /// About a process.
    Stop(Ask),
    /// About a process that its owner wants stopped, and what it started.
    Named(AskNamed),
    /// About the network of this machine.
    Network(AskNetwork),
}

/// The answer to a [`Request`], of the same kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Reply {
    /// What was done to the process.
    Stop(Answer),
    /// What was done to the process, and to what it started.
    Named(AnswerNamed),
    /// How the network is now.
    Network(AnswerNetwork),
}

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

/// What a process did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// It wrote them.
    Writer,
    /// It started those that did.
    Parent,
    /// It went to the Internet once a secret was read, by itself or by the one that started it (ADR 0050).
    Sender,
    /// It read the secret.
    Reader,
    /// It lets someone elsewhere control this machine (ADR 0052).
    Controller,
    /// An alert is about it, and its owner wants it stopped (ADR 0061).
    Named,
}

impl Role {
    /// Its name, as in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Writer => "writer",
            Self::Parent => "parent",
            Self::Sender => "sender",
            Self::Reader => "reader",
            Self::Controller => "controller",
            Self::Named => "named",
        }
    }

    /// Whether it is about a secret.
    #[must_use]
    pub fn is_theft(self) -> bool {
        matches!(self, Self::Sender | Self::Reader)
    }

    /// Whether its connections are closed too, and on Windows its program shut out of the network.
    #[must_use]
    pub fn is_cut_off(self) -> bool {
        self.is_theft() || matches!(self, Self::Controller | Self::Named)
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
    /// How many of its connections were closed, or would have been.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub closed: u32,
    /// Whether its program was shut out of the network, or would have been: on Windows.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shut_out: bool,
}

/// For serde, which gives a reference.
#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde wants it")]
pub(crate) fn is_zero(number: &u32) -> bool {
    *number == 0
}

/// A request of a person, about the process of an alert: pause it, or end it on Windows, and what it started (ADR 0061). There is no simulation of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskNamed {
    /// Given back in the answer.
    pub id: u64,
    /// The process.
    pub pid: u32,
    /// When it was seen at work: a process that started later is another one.
    pub seen: Timestamp,
    /// Who asks, as the kernel says it: only root has the processes of others stopped. `None` on Windows, which does not say it.
    pub asker: Option<u32>,
}

/// The answer to an [`AskNamed`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerNamed {
    /// The one of the request.
    pub id: u64,
    /// What was done to the process itself.
    pub outcome: Outcome,
    /// The process, if it was still there.
    pub process: Option<Seen>,
    /// How many of those that it started were stopped too.
    pub others: u32,
    /// How many of those that it started go on, as they belong to someone else than who asks.
    pub left: u32,
    /// How many of their connections were closed.
    pub closed: u32,
    /// Whether the program of one of them, or more, was shut out of the network: on Windows.
    pub shut_out: bool,
}

/// A request about the network of this machine (ADR 0051). Nothing asks to give it back: only an administrator does, without us.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskNetwork {
    /// Given back in the answer.
    pub id: u64,
    /// Whether to cut it, or only to say how it is.
    pub cut: bool,
}

/// The answer to an [`AskNetwork`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerNetwork {
    /// The one of the request.
    pub id: u64,
    /// How it is.
    pub network: Network,
}

/// How the network of this machine is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Network {
    /// Nothing of ours cuts it.
    Open,
    /// We cut it.
    Cut,
    /// It cannot be cut: `nftables` is not installed, or the firewall of Windows is off.
    NoFirewall,
    /// The system refused, or did not say.
    Failed,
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
    /// Its program was shut out of the network, and it runs: a service of Windows, which would start again (ADR 0052).
    ShutOut,
    /// It would have been.
    WouldShutOut,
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
    /// Spared: it belongs to someone else than who asks (ADR 0061).
    NotYours,
    /// Spared: too many were stopped in the last minute.
    TooMany,
    /// The system refused.
    Failed,
}

impl Outcome {
    /// Whether something was done, or would have been: it was not spared.
    #[must_use]
    pub fn is_done(self) -> bool {
        self.is_simulated() || matches!(self, Self::Paused | Self::Ended | Self::ShutOut)
    }

    /// Whether this is only what would have been done.
    #[must_use]
    pub fn is_simulated(self) -> bool {
        matches!(self, Self::WouldPause | Self::WouldEnd | Self::WouldShutOut)
    }

    /// Its name, as in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Paused => "paused",
            Self::WouldPause => "would_pause",
            Self::Ended => "ended",
            Self::WouldEnd => "would_end",
            Self::ShutOut => "shut_out",
            Self::WouldShutOut => "would_shut_out",
            Self::Gone => "gone",
            Self::Another => "another",
            Self::System => "system",
            Self::Vital => "vital",
            Self::Desktop => "desktop",
            Self::NotYours => "not_yours",
            Self::TooMany => "too_many",
            Self::Failed => "failed",
        }
    }

    /// In a few words, for people.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::Paused => "paused",
            Self::WouldPause => "would have been paused",
            Self::Ended => "ended",
            Self::WouldEnd => "would have been ended",
            Self::ShutOut => "kept out of the network",
            Self::WouldShutOut => "would have been kept out of the network",
            Self::Gone => "already gone",
            Self::Another => "already gone, and its number given to another process",
            Self::System => "spared: a service of the system",
            Self::Vital => "spared: the session or Tracewarden lives by it",
            Self::Desktop => "spared: it is part of the desktop",
            Self::NotYours => "spared: it belongs to someone else",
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
