//! Append-only, hash-chained event journal (TW-SELF-002).
//!
//! Every event is stored in a record that holds the hash of the record before it, so deleting,
//! editing or reordering a record breaks the chain and is detected. Design, format and limits:
//! `docs/adr/0008-hash-chained-event-journal.md`.
//!
//! - [`Journal`] appends events and alerts, rotates segments and syncs them to disk;
//! - [`read`] reads every entry back, checking the chain as it goes;
//! - [`verify`] checks the whole chain and reports the first break;
//! - [`Journal::head`] and [`verify_against`] tie the journal to an anchor kept elsewhere.

mod error;
mod format;
mod fs;
mod quarantine;
mod reader;
mod writer;

use std::path::{Path, PathBuf};

use tw_schema::Event;
use tw_schema::alert::Alert;

pub use error::{Break, BreakReason, JournalError};
pub use format::{
    Digest, HeaderFault, MAX_PAYLOAD_LEN, ParseDigestError, RECORD_OVERHEAD, SEGMENT_HEADER_LEN,
};
pub use quarantine::Restart;
pub use writer::{CrashRepair, FsyncPolicy, Journal, JournalConfig, OpenReport, Pruned, Tampering};

pub(crate) use format::RecordKind;
use reader::{RawRecord, Walker};

/// A record of the chain, identified by its sequence number and hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Anchor {
    /// Sequence number of the record.
    pub seq: u64,
    /// Hash of the record.
    pub hash: Digest,
}

/// Result of [`verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verification {
    /// Every segment and record is in place.
    Intact(Summary),
    /// The chain is broken; this is the first problem found.
    Broken(Break),
}

/// What a successful [`verify`] walked through.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Summary {
    /// Number of segment files.
    pub segments: usize,
    /// Number of records.
    pub records: u64,
    /// Sequence number of the oldest record, if any.
    pub first_seq: Option<u64>,
    /// The newest record, if any: compare it with an anchor kept elsewhere.
    pub last: Option<Anchor>,
    /// End of the newest segment left incomplete by a crash; [`Journal::open`] cuts it.
    pub torn_tail: Option<TornTail>,
}

/// The end of the newest segment, left incomplete by a crash such as a power cut.
///
/// Only the newest segment can be torn: older ones were synced before the next one was
/// created, so the same damage there is reported as a break.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TornTail {
    /// The segment file.
    pub segment: PathBuf,
    /// Where the incomplete data starts; 0 when the segment header itself is incomplete.
    pub offset: u64,
    /// Number of bytes from `offset` to the end of the file.
    pub len: u64,
}

/// Checks the whole chain of the journal in `dir`.
///
/// Every record must match its hash, follow the one before it, and sit in the segment named
/// after it; every header must continue the previous segment; the oldest segment must start
/// the chain. Reports the first problem with its location and reason. Permissions are not
/// checked, so a copy of a journal can be verified anywhere.
///
/// # Errors
///
/// Fails on an I/O error. A broken chain is not an error: it is [`Verification::Broken`].
pub fn verify(dir: impl AsRef<Path>) -> Result<Verification, JournalError> {
    let mut walker = Walker::new(fs::list_segments(dir.as_ref())?);
    match walk(&mut walker, |_, _| {})? {
        Some(broken) => Ok(Verification::Broken(broken)),
        None => Ok(Verification::Intact(summary(walker))),
    }
}

/// Checks the whole chain like [`verify`], then checks that it still holds the record of
/// `anchor`, a head exported earlier with [`Journal::head`].
///
/// This detects what `verify` cannot: newest records removed (the chain that remains is
/// valid) and a chain rewritten from the start. It is only as trustworthy as the place the
/// anchor was kept. An anchor older than the oldest record kept by retention cannot be
/// checked and is reported as such, except the last record removed, still known from the
/// next segment's header.
///
/// # Errors
///
/// Fails on an I/O error. A mismatch is not an error: it is [`Verification::Broken`].
pub fn verify_against(
    dir: impl AsRef<Path>,
    anchor: &Anchor,
) -> Result<Verification, JournalError> {
    let mut walker = Walker::new(fs::list_segments(dir.as_ref())?);
    let mut at_anchor = None;
    let walked = walk(&mut walker, |record, segment| {
        if record.seq == anchor.seq {
            at_anchor = Some((record.hash, segment.to_path_buf(), record.offset));
        }
    })?;
    if let Some(broken) = walked {
        return Ok(Verification::Broken(broken));
    }
    let mismatch = |segment, offset, reason| {
        Ok(Verification::Broken(Break {
            segment,
            offset,
            seq: Some(anchor.seq),
            reason,
        }))
    };
    let last_seq = walker.last.map_or(0, |last| last.seq);
    match at_anchor {
        Some((hash, segment, offset)) => {
            if hash != anchor.hash {
                return mismatch(
                    segment,
                    offset,
                    BreakReason::AnchorMismatch { seq: anchor.seq },
                );
            }
        }
        None if anchor.seq > last_seq => {
            let reason = BreakReason::TailMissing {
                anchor_seq: anchor.seq,
                last_seq,
            };
            return mismatch(walker.last_opened(), walker.last_segment_len, reason);
        }
        None => {
            // Before the first record: only the one just before it is still known.
            let first_seq = walker.first_seq.unwrap_or(last_seq.saturating_add(1));
            let (segment, prev) = walker.start().unwrap_or((PathBuf::new(), Digest::GENESIS));
            if anchor.seq.saturating_add(1) != first_seq {
                let reason = BreakReason::AnchorPruned {
                    anchor_seq: anchor.seq,
                    first_seq,
                };
                return mismatch(segment, 0, reason);
            }
            if prev != anchor.hash {
                return mismatch(segment, 0, BreakReason::AnchorMismatch { seq: anchor.seq });
            }
        }
    }
    Ok(Verification::Intact(summary(walker)))
}

/// Walks every record, handing each to `visit` with its segment; returns the first break.
fn walk(
    walker: &mut Walker,
    mut visit: impl FnMut(&RawRecord, &Path),
) -> Result<Option<Break>, JournalError> {
    loop {
        match walker.next_record() {
            Ok(Some(record)) => visit(&record, &walker.current_segment()),
            Ok(None) => return Ok(None),
            Err(reader::Stop::Broken(broken)) => return Ok(Some(broken)),
            Err(reader::Stop::Io(error)) => return Err(error),
        }
    }
}

fn summary(walker: Walker) -> Summary {
    Summary {
        segments: walker.segments_seen(),
        records: walker.records,
        first_seq: walker.first_seq,
        last: walker.last,
        torn_tail: walker.torn_tail,
    }
}

/// One entry of the journal, as read back.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Entry {
    /// An event.
    Event {
        /// Sequence number of its record.
        seq: u64,
        /// The event, decoded and validated again; boxed, as events are much larger than the
        /// other entries.
        event: Box<Event>,
    },
    /// An alert (ADR 0013).
    Alert {
        /// Sequence number of its record.
        seq: u64,
        /// The alert, decoded and checked again; boxed, as alerts are much larger than the
        /// other entries.
        alert: Box<Alert>,
    },
    /// A prune marker: the oldest segments, up to this record, were removed by retention.
    Prune {
        /// Sequence number of the marker.
        seq: u64,
        /// The last record removed.
        removed_through: Anchor,
    },
    /// The first record of a chain restarted after tampering: what was set aside and why.
    Restart {
        /// Sequence number of its record (1: it starts a chain).
        seq: u64,
        /// What the restart record holds.
        restart: Restart,
    },
}

/// Reads every entry of the journal in `dir`, oldest first.
///
/// The chain is checked as entries are read: the iterator yields an error and stops at the
/// first break. Events are decoded with the strict event decoder, which reads `tw.event/1` and
/// `tw.event/2`, and alerts with the strict `tw.alert/1` decoder.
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
            Ok(Some(record)) => decode_entry(record, &self.walker.current_segment()),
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

fn decode_entry(record: RawRecord, segment: &Path) -> Result<Entry, JournalError> {
    let seq = record.seq;
    let bad_payload = || {
        JournalError::Broken(Break {
            segment: segment.to_path_buf(),
            offset: record.offset,
            seq: Some(seq),
            reason: BreakReason::BadPayload,
        })
    };
    match record.kind {
        RecordKind::Event => Event::from_json(&record.payload)
            .map(|event| Entry::Event {
                seq,
                event: Box::new(event),
            })
            .map_err(|source| JournalError::Decode { seq, source }),
        RecordKind::Alert => Alert::from_json(&record.payload)
            .map(|alert| Entry::Alert {
                seq,
                alert: Box::new(alert),
            })
            .map_err(|source| JournalError::Decode { seq, source }),
        RecordKind::Restart => Restart::decode(&record.payload)
            .map(|restart| Entry::Restart { seq, restart })
            .ok_or_else(bad_payload),
        RecordKind::Prune => format::decode_prune(&record.payload)
            .map(|removed_through| Entry::Prune {
                seq,
                removed_through,
            })
            .ok_or_else(bad_payload),
    }
}
