//! Walking segments and checking the chain.
//!
//! Journal files are untrusted input: every length is checked against the maximum before
//! anything is allocated, and every record is checked against its hash and its place in the
//! chain before it is handed out.

use std::fs::File;
use std::io::{self, BufReader, Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};

use super::error::{Break, BreakReason, JournalError, io_error};
use super::format::HeaderFault;
use super::format::{
    Digest, MAX_PAYLOAD_LEN, RECORD_OVERHEAD, RECORD_PREFIX_LEN, RecordKind, RecordPrefix,
    SEGMENT_HEADER_LEN, SegmentHeader, decode_prune, record_hash_raw,
};
use super::fs::SegmentFile;
use super::{Anchor, TornTail};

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
                BreakReason::BadHeader(HeaderFault::Truncated),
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
            // Even a cut prefix must not declare an impossible length: that was forged.
            if remaining >= 4 {
                let mut len = [0_u8; 4];
                self.read(&mut len)?;
                let len = u32::from_le_bytes(len);
                if len as usize > MAX_PAYLOAD_LEN {
                    let len = u64::from(len);
                    return Err(broken(&self.path, offset, BreakReason::Oversized { len }));
                }
            }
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

/// The oldest segment of a walk, checked against the start of the chain at the end.
struct FirstSegment {
    path: PathBuf,
    header_prev: Digest,
    name_seq: u64,
}

/// The latest prune marker of a walk: which records it says were removed, and where it is.
struct PruneMark {
    through: Anchor,
    path: PathBuf,
    offset: u64,
    seq: u64,
}

/// Walks the records of several segments in order and checks that they form one chain.
///
/// A full walk also checks, once every segment is read, that the chain starts at its beginning,
/// so removing the oldest segments is detected.
pub(crate) struct Walker {
    segments: Vec<SegmentFile>,
    next_segment: usize,
    current: Option<SegmentReader>,
    /// Sequence number the current segment's file name announces.
    current_name_seq: u64,
    /// Hash the next record must point to; meaningful once a segment is open.
    link: Digest,
    /// Whether a segment was opened, so the next header must continue the chain.
    started: bool,
    /// Sequence number the next record must have, once the first one is known.
    expected_seq: Option<u64>,
    /// Whether no record of the current segment was read yet.
    first_in_segment: bool,
    /// Whether to check the start of the chain at the end (not when resuming a last segment).
    check_start: bool,
    finished: bool,
    first_segment: Option<FirstSegment>,
    /// First sequence number and header `prev_hash` of every segment opened.
    boundaries: Vec<(u64, Digest)>,
    latest_prune: Option<PruneMark>,
    pub(crate) records: u64,
    pub(crate) first_seq: Option<u64>,
    pub(crate) last: Option<Anchor>,
    /// End of the last segment left incomplete by a crash, if any.
    pub(crate) torn_tail: Option<TornTail>,
    /// Length of the last segment opened, once it has been read to the end.
    pub(crate) last_segment_len: u64,
}

impl Walker {
    /// Walks a whole journal, from its first segment.
    pub(crate) fn new(segments: Vec<SegmentFile>) -> Self {
        Self {
            segments,
            next_segment: 0,
            current: None,
            current_name_seq: 0,
            link: Digest::GENESIS,
            started: false,
            expected_seq: None,
            first_in_segment: false,
            check_start: true,
            finished: false,
            first_segment: None,
            boundaries: Vec::new(),
            latest_prune: None,
            records: 0,
            first_seq: None,
            last: None,
            torn_tail: None,
            last_segment_len: 0,
        }
    }

    /// Walks only the last segment, to resume writing after it.
    pub(crate) fn tail(segment: SegmentFile) -> Self {
        Self::unanchored(vec![segment])
    }

    /// Walks consecutive segments without checking where the chain starts.
    pub(crate) fn unanchored(segments: Vec<SegmentFile>) -> Self {
        Self {
            check_start: false,
            ..Self::new(segments)
        }
    }

    /// Number of segments opened so far.
    pub(crate) fn segments_seen(&self) -> usize {
        self.next_segment
    }

    /// The hash the next record must point to: the last record, or the last header read.
    pub(crate) fn link(&self) -> Digest {
        self.link
    }

    /// Returns the next record that is valid and in its place, or `None` at the end.
    pub(crate) fn next_record(&mut self) -> Result<Option<RawRecord>, Stop> {
        loop {
            if self.finished {
                return Ok(None);
            }
            let Some(reader) = self.current.as_mut() else {
                if !self.open_next_segment()? {
                    self.finished = true;
                    self.check_chain_start()?;
                    return Ok(None);
                }
                continue;
            };
            // Done with `reader` (a borrow of `self.current`) before `self` is used again.
            let file_len = reader.file_len;
            let path = reader.path.clone();
            let next = reader.next_record();
            // A crash can only tear the end of the newest segment.
            let (next, segment_end) = match next {
                Err(Stop::Broken(found)) if self.in_last_segment() => {
                    match torn_record(&path, file_len, &found)? {
                        Some(torn) => {
                            let end = torn.offset;
                            self.torn_tail = Some(torn);
                            (Ok(None), end)
                        }
                        None => (Err(Stop::Broken(found)), file_len),
                    }
                }
                other => (other, file_len),
            };
            let Some(record) = next.map_err(|stop| self.with_seq(stop))? else {
                self.check_empty_segment_name(&path)?;
                self.last_segment_len = segment_end;
                self.current = None;
                continue;
            };
            self.check_place(&path, &record)?;
            if record.kind == RecordKind::Prune {
                self.note_prune(&path, &record)?;
            }
            self.first_in_segment = false;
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
        let Some(segment) = self.segments.get(self.next_segment).cloned() else {
            return Ok(false);
        };
        self.next_segment += 1;
        let mut reader = match SegmentReader::open(&segment.path) {
            Ok(reader) => reader,
            Err(Stop::Broken(found))
                if self.in_last_segment() && matches!(found.reason, BreakReason::BadHeader(_)) =>
            {
                // A crash while rotating can leave the newest header incomplete.
                return match torn_header(&segment.path)? {
                    Some(torn) => {
                        self.torn_tail = Some(torn);
                        Ok(false)
                    }
                    None => Err(self.with_seq(Stop::Broken(found))),
                };
            }
            Err(stop) => return Err(self.with_seq(stop)),
        };
        if self.started && reader.header.prev_hash != self.link {
            // Either the segments before this one are gone, or this header was forged: the
            // first record tells which.
            let reason = match (reader.next_record(), self.expected_seq) {
                (Ok(Some(first)), Some(expected)) if first.seq > expected => {
                    BreakReason::MissingSegment {
                        expected,
                        found: first.seq,
                    }
                }
                _ => BreakReason::BadHeader(HeaderFault::PrevHashMismatch),
            };
            return Err(self.with_seq(broken(&segment.path, 0, reason)));
        }
        self.boundaries
            .push((segment.first_seq, reader.header.prev_hash));
        if !self.started {
            self.first_segment = Some(FirstSegment {
                path: segment.path.clone(),
                header_prev: reader.header.prev_hash,
                name_seq: segment.first_seq,
            });
        }
        self.link = reader.header.hash();
        self.started = true;
        self.first_in_segment = true;
        self.current_name_seq = segment.first_seq;
        self.last_segment_len = reader.file_len;
        self.current = Some(reader);
        Ok(true)
    }

    /// The segment of the record last returned, or of the walk's last break.
    pub(crate) fn current_segment(&self) -> PathBuf {
        self.current
            .as_ref()
            .map_or_else(PathBuf::new, |reader| reader.path.clone())
    }

    /// The first segment of the walk and its header's `prev_hash`, once it was opened.
    pub(crate) fn start(&self) -> Option<(PathBuf, Digest)> {
        self.first_segment
            .as_ref()
            .map(|first| (first.path.clone(), first.header_prev))
    }

    /// The last segment opened.
    pub(crate) fn last_opened(&self) -> PathBuf {
        self.next_segment
            .checked_sub(1)
            .and_then(|index| self.segments.get(index))
            .map_or_else(PathBuf::new, |segment| segment.path.clone())
    }

    /// Whether the segment being read is the last one of the walk.
    fn in_last_segment(&self) -> bool {
        self.next_segment == self.segments.len()
    }

    /// Checks that a record carries the expected sequence number, sits in the segment named
    /// after it, and points to the right link.
    fn check_place(&self, path: &Path, record: &RawRecord) -> Result<(), Stop> {
        let fail = |reason| Err(self.with_seq(broken(path, record.offset, reason)));
        if let Some(expected) = self.expected_seq {
            if record.seq > expected {
                return if self.appears_later(path, record.offset, expected) {
                    fail(BreakReason::Reordered {
                        expected,
                        found: record.seq,
                    })
                } else {
                    fail(BreakReason::Missing {
                        expected,
                        found: record.seq,
                    })
                };
            }
            if record.seq < expected {
                return fail(BreakReason::Reordered {
                    expected,
                    found: record.seq,
                });
            }
        }
        if self.first_in_segment && record.seq != self.current_name_seq {
            return Err(self.with_seq(broken(
                path,
                0,
                BreakReason::MisnamedSegment {
                    name_seq: self.current_name_seq,
                    first_seq: record.seq,
                },
            )));
        }
        if record.prev_hash != self.link {
            return if self.first_in_segment {
                // The first record points to the header's hash: a header field changed.
                fail(BreakReason::BadHeader(HeaderFault::HashMismatch))
            } else {
                fail(BreakReason::ChainMismatch)
            };
        }
        Ok(())
    }

    /// Whether a valid record with sequence number `seq` appears after `offset` in the
    /// segment: tells a reordering apart from a deletion. Only runs once a break is found.
    fn appears_later(&self, path: &Path, offset: u64, seq: u64) -> bool {
        let Ok(mut reader) = SegmentReader::open(path) else {
            return false;
        };
        while let Ok(Some(record)) = reader.next_record() {
            if record.offset > offset && record.seq == seq {
                return true;
            }
        }
        false
    }

    /// A segment without records must be named after the record expected next: `open` uses
    /// that name to continue the chain.
    fn check_empty_segment_name(&self, path: &Path) -> Result<(), Stop> {
        if !self.first_in_segment {
            return Ok(());
        }
        match self.expected_seq {
            Some(expected) if expected != self.current_name_seq => Err(broken(
                path,
                0,
                BreakReason::MisnamedSegment {
                    name_seq: self.current_name_seq,
                    first_seq: expected,
                },
            )),
            _ => Ok(()),
        }
    }

    /// Checks that the chain starts at its beginning: the oldest segment points to the genesis
    /// hash and starts at record 1.
    ///
    /// After retention, the latest prune marker says where the chain now starts: the segment
    /// after the last record removed must exist and point to that record's hash. A crash
    /// between the marker and the end of the deletions (oldest first) leaves older segments in
    /// place; they still verify, since the chain links them back from that segment.
    fn check_chain_start(&self) -> Result<(), Stop> {
        let Some(first) = self.first_segment.as_ref().filter(|_| self.check_start) else {
            return Ok(());
        };
        let found_first = self.first_seq.unwrap_or(first.name_seq);
        let missing = |expected_first| {
            Err(Stop::Broken(Break {
                segment: first.path.clone(),
                offset: 0,
                seq: Some(found_first),
                reason: BreakReason::OldestSegmentsMissing {
                    expected_first,
                    found_first,
                },
            }))
        };
        let Some(mark) = &self.latest_prune else {
            if first.header_prev == Digest::GENESIS && found_first == 1 {
                return Ok(());
            }
            return missing(1);
        };
        let boundary = mark.through.seq.saturating_add(1);
        if found_first > boundary {
            return missing(boundary);
        }
        let anchored = self
            .boundaries
            .iter()
            .any(|&(seq, prev)| seq == boundary && prev == mark.through.hash);
        if anchored {
            return Ok(());
        }
        // The marker points to no segment boundary: it was not written by `prune`.
        Err(Stop::Broken(Break {
            segment: mark.path.clone(),
            offset: mark.offset,
            seq: Some(mark.seq),
            reason: BreakReason::BadPayload,
        }))
    }

    /// Checks a prune marker's payload and keeps it as the latest one.
    fn note_prune(&mut self, path: &Path, record: &RawRecord) -> Result<(), Stop> {
        match decode_prune(&record.payload) {
            Some(through) if through.seq < record.seq => {
                self.latest_prune = Some(PruneMark {
                    through,
                    path: path.to_path_buf(),
                    offset: record.offset,
                    seq: record.seq,
                });
                Ok(())
            }
            _ => Err(Stop::Broken(Break {
                segment: path.to_path_buf(),
                offset: record.offset,
                seq: Some(record.seq),
                reason: BreakReason::BadPayload,
            })),
        }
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

/// Length of a stored record hash.
const HASH_LEN: u64 = 32;

/// Whether the first failing record of the last segment was torn by a crash rather than
/// tampered with.
///
/// Only two shapes come from a power cut: a record whose valid length runs past the end of
/// the file (the write did not finish), and a file ending in zeros that start inside the
/// record and cover at least its whole stored hash (the size reached the disk, the data did
/// not). A complete record with non-zero content and a wrong hash is tampering, and so is an
/// impossible length.
fn torn_record(path: &Path, file_len: u64, found: &Break) -> Result<Option<TornTail>, Stop> {
    let torn = match found.reason {
        BreakReason::Truncated => true,
        BreakReason::Modified => {
            let mut file = File::open(path).map_err(io_error(path))?;
            let mut len = [0_u8; 4];
            file.seek(SeekFrom::Start(found.offset))
                .and_then(|_| file.read_exact(&mut len))
                .map_err(io_error(path))?;
            let record_end =
                found.offset + RECORD_OVERHEAD as u64 + u64::from(u32::from_le_bytes(len));
            let zeros =
                zero_run_start(&mut file, found.offset, file_len).map_err(io_error(path))?;
            zeros.saturating_add(HASH_LEN) <= record_end
        }
        _ => false,
    };
    Ok(torn.then(|| TornTail {
        segment: path.to_path_buf(),
        offset: found.offset,
        len: file_len - found.offset,
    }))
}

/// Whether a bad header of the last segment was torn by a crash: the file is shorter than a
/// header, or holds nothing but zeros.
fn torn_header(path: &Path) -> Result<Option<TornTail>, Stop> {
    let mut file = File::open(path).map_err(io_error(path))?;
    let file_len = file.metadata().map_err(io_error(path))?.len();
    let torn = file_len < SEGMENT_HEADER_LEN as u64
        || zero_run_start(&mut file, 0, file_len).map_err(io_error(path))? == 0;
    Ok(torn.then(|| TornTail {
        segment: path.to_path_buf(),
        offset: 0,
        len: file_len,
    }))
}

/// Start of the run of zero bytes that ends the file, looking no earlier than `floor`.
fn zero_run_start(file: &mut File, floor: u64, file_len: u64) -> io::Result<u64> {
    let mut chunk = [0_u8; 8192];
    let mut end = file_len;
    while end > floor {
        let start = end.saturating_sub(chunk.len() as u64).max(floor);
        let part = &mut chunk[..(end - start) as usize];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(part)?;
        if let Some(last_non_zero) = part.iter().rposition(|&byte| byte != 0) {
            return Ok(start + last_non_zero as u64 + 1);
        }
        end = start;
    }
    Ok(floor)
}
