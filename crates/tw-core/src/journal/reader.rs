//! Walking segments and checking the chain.
//!
//! Journal files are untrusted input: every length is checked against the maximum before
//! anything is allocated, and every record is checked against its hash and its place in the
//! chain before it is handed out.

use std::fs::File;
use std::io::{BufReader, Read as _};
use std::path::{Path, PathBuf};

use super::Anchor;
use super::error::{Break, BreakReason, JournalError, io_error};
use super::format::{
    Digest, MAX_PAYLOAD_LEN, RECORD_PREFIX_LEN, RecordKind, RecordPrefix, SEGMENT_HEADER_LEN,
    SegmentHeader, record_hash_raw,
};
use super::fs::SegmentFile;

/// Why a walk stopped early.
#[derive(Debug)]
pub(crate) enum Stop {
    /// Reading failed.
    Io(JournalError),
    /// The chain is broken.
    Broken(Break),
}

impl From<JournalError> for Stop {
    fn from(error: JournalError) -> Self {
        Self::Io(error)
    }
}

impl From<Stop> for JournalError {
    fn from(stop: Stop) -> Self {
        match stop {
            Stop::Io(error) => error,
            Stop::Broken(broken) => Self::Broken(broken),
        }
    }
}

fn broken(path: &Path, offset: u64, reason: BreakReason) -> Stop {
    Stop::Broken(Break {
        segment: path.to_path_buf(),
        offset,
        seq: None,
        reason,
    })
}

/// A record whose bytes match its hash. Its place in the chain is not checked yet.
#[derive(Debug)]
pub(crate) struct RawRecord {
    pub(crate) offset: u64,
    pub(crate) seq: u64,
    pub(crate) prev_hash: Digest,
    pub(crate) kind: RecordKind,
    pub(crate) payload: Vec<u8>,
    pub(crate) hash: Digest,
}

/// Reads the records of one segment file, in order.
pub(crate) struct SegmentReader {
    pub(crate) path: PathBuf,
    reader: BufReader<File>,
    pub(crate) file_len: u64,
    pub(crate) offset: u64,
    pub(crate) header: SegmentHeader,
}

impl SegmentReader {
    /// Opens a segment and reads its header.
    pub(crate) fn open(path: &Path) -> Result<Self, Stop> {
        let file = File::open(path).map_err(io_error(path))?;
        let file_len = file.metadata().map_err(io_error(path))?.len();
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        if file_len < SEGMENT_HEADER_LEN as u64 {
            return Err(broken(
                path,
                0,
                BreakReason::BadHeader(super::HeaderFault::Truncated),
            ));
        }
        let mut bytes = [0_u8; SEGMENT_HEADER_LEN];
        reader.read_exact(&mut bytes).map_err(io_error(path))?;
        let header = SegmentHeader::decode(&bytes)
            .map_err(|fault| broken(path, 0, BreakReason::BadHeader(fault)))?;
        Ok(Self {
            path: path.to_path_buf(),
            reader,
            file_len,
            offset: SEGMENT_HEADER_LEN as u64,
            header,
        })
    }

    /// Reads the next record, or `None` at the end of the file.
    pub(crate) fn next_record(&mut self) -> Result<Option<RawRecord>, Stop> {
        let offset = self.offset;
        if offset == self.file_len {
            return Ok(None);
        }
        let remaining = self.file_len - offset;
        if remaining < RECORD_PREFIX_LEN as u64 {
            return Err(broken(&self.path, offset, BreakReason::Truncated));
        }
        let mut prefix_bytes = [0_u8; RECORD_PREFIX_LEN];
        self.read(&mut prefix_bytes)?;
        let prefix = RecordPrefix::decode(&prefix_bytes);

        // Checked before allocating: the length comes from the file.
        if prefix.len as usize > MAX_PAYLOAD_LEN {
            let len = u64::from(prefix.len);
            return Err(broken(&self.path, offset, BreakReason::Oversized { len }));
        }
        if prefix.total_len() > remaining {
            return Err(broken(&self.path, offset, BreakReason::Truncated));
        }
        let mut payload = vec![0_u8; prefix.len as usize];
        self.read(&mut payload)?;
        let mut stored = [0_u8; 32];
        self.read(&mut stored)?;

        let computed = record_hash_raw(prefix.seq, &prefix.prev_hash, prefix.kind, &payload);
        if computed.as_bytes() != &stored {
            return Err(broken(&self.path, offset, BreakReason::Modified));
        }
        let kind = RecordKind::from_byte(prefix.kind)
            .ok_or_else(|| broken(&self.path, offset, BreakReason::UnknownKind(prefix.kind)))?;
        self.offset += prefix.total_len();
        Ok(Some(RawRecord {
            offset,
            seq: prefix.seq,
            prev_hash: prefix.prev_hash,
            kind,
            payload,
            hash: computed,
        }))
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<(), Stop> {
        self.reader
            .read_exact(buf)
            .map_err(|error| Stop::Io(io_error(&self.path)(error)))
    }
}

/// Walks the records of several segments in order and checks that they form one chain.
pub(crate) struct Walker {
    segments: Vec<SegmentFile>,
    next_segment: usize,
    current: Option<SegmentReader>,
    /// Hash the next record must point to; meaningful once a segment is open.
    link: Digest,
    /// Whether a segment was opened, so the next header must continue the chain.
    started: bool,
    /// Sequence number the next record must have, once the first one is known.
    expected_seq: Option<u64>,
    pub(crate) records: u64,
    pub(crate) first_seq: Option<u64>,
    pub(crate) last: Option<Anchor>,
    /// Length of the last segment opened, once it has been read to the end.
    pub(crate) last_segment_len: u64,
}

impl Walker {
    pub(crate) fn new(segments: Vec<SegmentFile>) -> Self {
        Self {
            segments,
            next_segment: 0,
            current: None,
            link: Digest::GENESIS,
            started: false,
            expected_seq: None,
            records: 0,
            first_seq: None,
            last: None,
            last_segment_len: 0,
        }
    }

    /// The hash the next record must point to: the last record, or the last header read.
    pub(crate) fn link(&self) -> Digest {
        self.link
    }

    /// Returns the next record that is valid and in its place, or `None` at the end.
    pub(crate) fn next_record(&mut self) -> Result<Option<RawRecord>, Stop> {
        loop {
            let Some(reader) = self.current.as_mut() else {
                if !self.open_next_segment()? {
                    return Ok(None);
                }
                continue;
            };
            // Done with `reader` (a borrow of `self.current`) before `self` is used again.
            let file_len = reader.file_len;
            let next = reader.next_record();
            let Some(record) = next.map_err(|stop| self.with_seq(stop))? else {
                self.last_segment_len = file_len;
                self.current = None;
                continue;
            };
            self.check_place(&record)?;
            self.link = record.hash;
            self.expected_seq = Some(record.seq.saturating_add(1));
            self.first_seq.get_or_insert(record.seq);
            self.last = Some(Anchor {
                seq: record.seq,
                hash: record.hash,
            });
            self.records += 1;
            return Ok(Some(record));
        }
    }

    /// Opens the next segment and checks its header against the chain so far.
    fn open_next_segment(&mut self) -> Result<bool, Stop> {
        let Some(segment) = self.segments.get(self.next_segment) else {
            return Ok(false);
        };
        let path = segment.path.clone();
        self.next_segment += 1;
        let reader = SegmentReader::open(&path)?;
        // Not a let chain: those need Rust 1.88 and the workspace supports 1.85.
        if self.started && reader.header.prev_hash != self.link {
            return Err(self.with_seq(broken(
                &path,
                0,
                BreakReason::BadHeader(super::HeaderFault::PrevHashMismatch),
            )));
        }
        self.link = reader.header.hash();
        self.started = true;
        self.last_segment_len = reader.file_len;
        self.current = Some(reader);
        Ok(true)
    }

    /// Checks that a record carries the expected sequence number and points to the right link.
    fn check_place(&self, record: &RawRecord) -> Result<(), Stop> {
        let in_sequence = self
            .expected_seq
            .is_none_or(|expected| record.seq == expected);
        let linked = self.link == record.prev_hash;
        if in_sequence && linked {
            return Ok(());
        }
        let path = self
            .current
            .as_ref()
            .map_or_else(PathBuf::new, |r| r.path.clone());
        Err(self.with_seq(broken(&path, record.offset, BreakReason::ChainMismatch)))
    }

    /// Fills in the sequence number expected where a break was found.
    fn with_seq(&self, stop: Stop) -> Stop {
        match stop {
            Stop::Broken(mut broken) => {
                broken.seq = broken.seq.or(self.expected_seq);
                Stop::Broken(broken)
            }
            io @ Stop::Io(_) => io,
        }
    }
}
