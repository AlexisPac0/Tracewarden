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

    /// The journal directory can be accessed by others, or its access list cannot be read. Only on Windows.
    #[error("{} must be left to the administrators and to tw-core; {who} has rights on it", path.display())]
    OpenToOthers {
        /// The directory.
        path: PathBuf,
        /// Who: a SID, or why it cannot be known.
        who: String,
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

    /// The event or alert could not be encoded.
    #[error("could not encode the event or alert: {0}")]
    Encode(#[source] tw_schema::JsonError),

    /// A record passed every integrity check but its event or alert cannot be decoded.
    #[error("journal record {seq} holds an event or alert that cannot be decoded: {source}")]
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

    /// A failed write could not be undone, or an `fsync` failed: appending more would follow
    /// garbage, or records reported as written may not be on disk.
    #[error("a write or sync failed unrecoverably; the journal refuses further writes")]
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
    /// A valid record is missing: the record found has a higher sequence number and the
    /// expected one does not appear later.
    Missing {
        /// Sequence number expected.
        expected: u64,
        /// Sequence number found.
        found: u64,
    },
    /// A valid record is out of place: an earlier one is repeated, or the expected one appears
    /// later in the segment.
    Reordered {
        /// Sequence number expected.
        expected: u64,
        /// Sequence number found.
        found: u64,
    },
    /// A whole segment is missing between two others.
    MissingSegment {
        /// First sequence number missing.
        expected: u64,
        /// First sequence number of the next segment present.
        found: u64,
    },
    /// The journal does not start where it should: its oldest segments were removed.
    OldestSegmentsMissing {
        /// Sequence number the journal should start at.
        expected_first: u64,
        /// Sequence number it starts at.
        found_first: u64,
    },
    /// A segment file is not named after the first record it holds.
    MisnamedSegment {
        /// Sequence number in the file name.
        name_seq: u64,
        /// Sequence number of its first record (or of the next record, for an empty segment).
        first_seq: u64,
    },
    /// The journal ends before the anchored record: its newest records were removed.
    TailMissing {
        /// Sequence number of the anchor.
        anchor_seq: u64,
        /// Sequence number of the last record found (0 if none).
        last_seq: u64,
    },
    /// The record with the anchor's sequence number has another hash: the chain was rewritten.
    AnchorMismatch {
        /// Sequence number of the anchor.
        seq: u64,
    },
    /// The anchored record was removed by retention, so the anchor can no longer be checked.
    AnchorPruned {
        /// Sequence number of the anchor.
        anchor_seq: u64,
        /// Sequence number the journal now starts at.
        first_seq: u64,
    },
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
            Self::Missing { expected, found } => write!(
                f,
                "records {expected} to {} are missing",
                found.saturating_sub(1)
            ),
            Self::Reordered { expected, found } => write!(
                f,
                "record {found} is where record {expected} should be: records were reordered \
                 or replayed"
            ),
            Self::MissingSegment { expected, found } => write!(
                f,
                "a segment is missing: records {expected} to {} are gone",
                found.saturating_sub(1)
            ),
            Self::OldestSegmentsMissing {
                expected_first,
                found_first,
            } => write!(
                f,
                "the journal starts at record {found_first} instead of {expected_first}: its \
                 oldest segments were removed"
            ),
            Self::MisnamedSegment {
                name_seq,
                first_seq,
            } => write!(
                f,
                "segment file is named for record {name_seq} but its first record is {first_seq}"
            ),
            Self::TailMissing {
                anchor_seq,
                last_seq,
            } => write!(
                f,
                "the journal ends at record {last_seq} but the anchor is record {anchor_seq}: its \
                 newest records were removed"
            ),
            Self::AnchorMismatch { seq } => write!(
                f,
                "record {seq} does not match the anchor: the chain was rewritten"
            ),
            Self::AnchorPruned {
                anchor_seq,
                first_seq,
            } => write!(
                f,
                "anchored record {anchor_seq} was removed by retention (the journal starts at \
                 {first_seq}) and can no longer be checked"
            ),
            Self::Truncated => f.write_str("record is cut short"),
            Self::UnknownKind(kind) => write!(f, "record has unknown kind {kind}"),
            Self::BadPayload => f.write_str("journal record has a malformed payload"),
        }
    }
}
