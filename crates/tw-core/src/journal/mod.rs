//! Append-only, hash-chained event journal (TW-SELF-002).
//!
//! Every event is stored in a record that holds the hash of the record before it, so deleting,
//! editing or reordering a record breaks the chain and is detected. Design, format and limits:
//! `docs/adr/0008-hash-chained-event-journal.md`.
//!
//! - [`Journal`] appends events, rotates segments and syncs them to disk;
//! - [`read`] reads every entry back, checking the chain as it goes.

mod error;
mod format;
mod fs;
mod reader;
mod writer;

use std::path::Path;

use tw_schema::Event;

pub use error::{Break, BreakReason, JournalError};
pub use format::{
    Digest, HeaderFault, MAX_PAYLOAD_LEN, ParseDigestError, RECORD_OVERHEAD, SEGMENT_HEADER_LEN,
};
pub use writer::{FsyncPolicy, Journal, JournalConfig, OpenReport};

use format::RecordKind;
use reader::{RawRecord, Walker};

/// A record of the chain, identified by its sequence number and hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Anchor {
    /// Sequence number of the record.
    pub seq: u64,
    /// Hash of the record.
    pub hash: Digest,
}

/// One entry of the journal, as read back.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Entry {
    /// An event.
    Event {
        /// Sequence number of its record.
        seq: u64,
        /// The event, decoded and validated again.
        event: Event,
    },
}

/// Reads every entry of the journal in `dir`, oldest first.
///
/// The chain is checked as entries are read: the iterator yields an error and stops at the
/// first break. Events are decoded with the strict `tw.event/1` decoder.
///
/// # Errors
///
/// Fails if the directory cannot be listed; later errors come from the iterator.
pub fn read(dir: impl AsRef<Path>) -> Result<Entries, JournalError> {
    let segments = fs::list_segments(dir.as_ref())?;
    Ok(Entries {
        walker: Walker::new(segments),
        done: false,
    })
}

/// Iterator over the entries of a journal, returned by [`read`].
pub struct Entries {
    walker: Walker,
    done: bool,
}

impl Iterator for Entries {
    type Item = Result<Entry, JournalError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let result = match self.walker.next_record() {
            Ok(Some(record)) => decode_entry(record),
            Ok(None) => {
                self.done = true;
                return None;
            }
            Err(stop) => Err(JournalError::from(stop)),
        };
        if result.is_err() {
            self.done = true;
        }
        Some(result)
    }
}

fn decode_entry(record: RawRecord) -> Result<Entry, JournalError> {
    let seq = record.seq;
    match record.kind {
        RecordKind::Event => Event::from_json(&record.payload)
            .map(|event| Entry::Event { seq, event })
            .map_err(|source| JournalError::Decode { seq, source }),
        RecordKind::Prune | RecordKind::Restart => Err(JournalError::Broken(Break {
            segment: std::path::PathBuf::new(),
            offset: record.offset,
            seq: Some(seq),
            reason: BreakReason::BadPayload,
        })),
    }
}
