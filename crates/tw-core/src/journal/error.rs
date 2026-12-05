//! Journal errors, and the description of a broken chain.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use super::format::HeaderFault;

/// An operation on the journal failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum JournalError {
    /// Reading or writing a file failed.
    #[error("journal I/O error on {}: {source}", path.display())]
    Io {
        /// File or directory concerned.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: io::Error,
    },

    /// The journal directory can be accessed by other users.
    #[error(
        "{} must be accessible only by its owner (mode 0700), it has mode {mode:o}",
        path.display()
    )]
    InsecureDirectory {
        /// The directory.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },

    /// A path that must be a regular file or directory is something else, such as a symbolic
    /// link.
    #[error(
        "{} is not a regular file or directory; symbolic links are refused",
        path.display()
    )]
    NotRegular {
        /// The path.
        path: PathBuf,
    },

    /// The configuration is not usable.
    #[error("invalid journal configuration: {0}")]
    InvalidConfig(&'static str),

    /// A record payload is larger than any valid event can be.
    #[error("record payload of {len} bytes exceeds the maximum of {max}")]
    RecordTooLarge {
        /// Size of the refused payload.
        len: usize,
        /// Maximum payload size.
        max: usize,
    },

    /// The event could not be encoded.
    #[error("could not encode the event: {0}")]
    Encode(#[source] tw_schema::JsonError),

    /// A record passed every integrity check but its event cannot be decoded.
    #[error("journal record {seq} holds an event that cannot be decoded: {source}")]
    Decode {
        /// Sequence number of the record.
        seq: u64,
        /// Decoding error.
        #[source]
        source: tw_schema::JsonError,
    },

    /// The chain is broken: see [`Break`].
    #[error("the journal is broken: {0}")]
    Broken(Break),

    /// A failed write could not be undone, so appending more would follow garbage.
    #[error("a failed write could not be undone; the journal refuses further writes")]
    Poisoned,
}

/// Builds the mapping from an I/O error to [`JournalError::Io`] for `path`.
pub(crate) fn io_error(path: &Path) -> impl FnOnce(io::Error) -> JournalError + '_ {
    move |source| JournalError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Where and why the chain is broken: the first problem found, in journal order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Break {
    /// Segment file where the problem was found.
    pub segment: PathBuf,
    /// Byte offset of the problem in that file.
    pub offset: u64,
    /// Sequence number expected at that position, when known.
    pub seq: Option<u64>,
    /// What is wrong.
    pub reason: BreakReason,
}

impl fmt::Display for Break {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} in {} at byte {}",
            self.reason,
            self.segment.display(),
            self.offset
        )?;
        if let Some(seq) = self.seq {
            write!(f, " (record {seq})")?;
        }
        Ok(())
    }
}

/// What is wrong with the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BreakReason {
    /// The record's content does not match its hash: it was edited.
    Modified,
    /// A valid record does not point to the record before it: the chain was rewritten.
    ChainMismatch,
    /// A segment header is invalid or does not fit the chain.
    BadHeader(HeaderFault),
    /// A record declares a payload larger than any valid event.
    Oversized {
        /// Declared payload length.
        len: u64,
    },
    /// A record is cut short before the end of the journal.
    Truncated,
    /// A record has a kind this build does not know.
    UnknownKind(u8),
    /// A journal-internal record (prune marker, chain restart) has a malformed payload.
    BadPayload,
}

impl fmt::Display for BreakReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Modified => f.write_str("record was modified"),
            Self::ChainMismatch => f.write_str("record does not continue the chain"),
            Self::BadHeader(fault) => write!(f, "bad segment header: {fault}"),
            Self::Oversized { len } => {
                write!(f, "record declares an oversized payload ({len} bytes)")
            }
            Self::Truncated => f.write_str("record is cut short"),
            Self::UnknownKind(kind) => write!(f, "record has unknown kind {kind}"),
            Self::BadPayload => f.write_str("journal record has a malformed payload"),
        }
    }
}
