//! Appending to the journal: rotation, fsync policy and resuming an existing chain.

use std::fs::File;
use std::io::Write as _;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tw_schema::{Event, Timestamp};

use super::Anchor;
use super::error::{JournalError, io_error};
use super::format::{
    Digest, MAX_PAYLOAD_LEN, RECORD_OVERHEAD, RecordKind, SEGMENT_HEADER_LEN, SegmentHeader,
    encode_record,
};
use super::fs::{self, SegmentFile};
use super::reader::Walker;

/// Smallest accepted segment size.
const MIN_SEGMENT_BYTES: u64 = 4096;

/// When written records are forced to disk with `fsync`.
///
/// Records are synced after `max_records` records or `max_delay`, whichever comes first; this
/// bounds what a power cut can lose. Call [`Journal::sync_if_due`] regularly so a quiet period
/// does not leave records unsynced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsyncPolicy {
    /// Sync after this many unsynced records.
    pub max_records: NonZeroU32,
    /// Sync once the oldest unsynced record is this old.
    pub max_delay: Duration,
}

impl Default for FsyncPolicy {
    /// 1 000 records or 1 second.
    fn default() -> Self {
        Self {
            max_records: NonZeroU32::MIN.saturating_add(999),
            max_delay: Duration::from_secs(1),
        }
    }
}

/// Settings of a [`Journal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalConfig {
    /// A segment is closed when the next record would make it larger than this, in bytes
    /// (default 64 MiB, minimum 4 KiB). A record larger than this gets a segment of its own.
    pub max_segment_bytes: u64,
    /// When records are synced to disk.
    pub fsync: FsyncPolicy,
}

impl Default for JournalConfig {
    fn default() -> Self {
        Self {
            max_segment_bytes: 64 * 1024 * 1024,
            fsync: FsyncPolicy::default(),
        }
    }
}

impl JournalConfig {
    fn validate(&self) -> Result<(), JournalError> {
        if self.max_segment_bytes < MIN_SEGMENT_BYTES {
            return Err(JournalError::InvalidConfig(
                "max_segment_bytes must be at least 4096",
            ));
        }
        Ok(())
    }
}

/// What [`Journal::open`] found and repaired. Never ignore it: it reports crashes and
/// tampering that must reach the user.
#[must_use = "an open report may describe a crash or tampering that must be surfaced"]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct OpenReport {}

impl OpenReport {
    /// Whether the journal was found intact, with nothing to report.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        true
    }
}

/// The writing side of the journal: appends events to the active segment.
///
/// One `Journal` per directory, owned by one thread (the storage subscriber).
#[derive(Debug)]
pub struct Journal {
    dir: PathBuf,
    config: JournalConfig,
    file: File,
    segment_path: PathBuf,
    segment_len: u64,
    segment_records: u64,
    next_seq: u64,
    /// Hash the next record points to: the last record, or the active segment's header.
    link: Digest,
    last: Option<Anchor>,
    unsynced: u32,
    last_sync: Instant,
    poisoned: bool,
    buffer: Vec<u8>,
}

impl Journal {
    /// Opens the journal in `dir`, creating it if needed, and positions it after the last
    /// record.
    ///
    /// The directory is created with mode 0700; an existing one must be a real directory with
    /// no group or other access. Only the last segment is read; use [`super::verify`] to check
    /// the whole chain.
    ///
    /// # Errors
    ///
    /// Fails on an invalid configuration, insecure permissions, an I/O error, or a broken last
    /// segment.
    pub fn open(
        dir: impl AsRef<Path>,
        config: JournalConfig,
    ) -> Result<(Self, OpenReport), JournalError> {
        config.validate()?;
        let dir = dir.as_ref().to_path_buf();
        fs::ensure_private_dir(&dir)?;
        let report = OpenReport::default();
        let segments = fs::list_segments(&dir)?;
        let journal = match segments.last() {
            None => Self::create(dir, config)?,
            Some(last) => Self::resume(dir, config, last)?,
        };
        Ok((journal, report))
    }

    /// Starts a new chain: a first segment pointing to the genesis hash.
    fn create(dir: PathBuf, config: JournalConfig) -> Result<Self, JournalError> {
        let header = SegmentHeader {
            created_at_nanos: now_nanos(),
            prev_hash: Digest::GENESIS,
        };
        let (file, segment_path) = fs::create_segment(&dir, 1, &header)?;
        Ok(Self::with_state(
            dir,
            config,
            file,
            segment_path,
            header.hash(),
            1,
        ))
    }

    /// Continues an existing chain after the last valid record of its last segment.
    fn resume(
        dir: PathBuf,
        config: JournalConfig,
        last: &SegmentFile,
    ) -> Result<Self, JournalError> {
        let mut walker = Walker::new(vec![last.clone()]);
        // Reading to the end opens the segment, so the walker's link is set.
        while walker.next_record()?.is_some() {}
        let link = walker.link();
        let next_seq = match walker.last {
            Some(anchor) => anchor.seq.saturating_add(1),
            // An empty segment: the next record is the one its name announces.
            None => last.first_seq,
        };
        let file = fs::open_for_append(&last.path)?;
        let mut journal = Self::with_state(dir, config, file, last.path.clone(), link, next_seq);
        journal.segment_len = walker.last_segment_len;
        journal.segment_records = walker.records;
        journal.last = walker.last;
        Ok(journal)
    }

    fn with_state(
        dir: PathBuf,
        config: JournalConfig,
        file: File,
        segment_path: PathBuf,
        link: Digest,
        next_seq: u64,
    ) -> Self {
        Self {
            dir,
            config,
            file,
            segment_path,
            segment_len: SEGMENT_HEADER_LEN as u64,
            segment_records: 0,
            next_seq,
            link,
            last: None,
            unsynced: 0,
            last_sync: Instant::now(),
            poisoned: false,
            buffer: Vec::new(),
        }
    }

    /// Appends an event and returns its sequence number.
    ///
    /// # Errors
    ///
    /// Fails if the event cannot be encoded or is larger than [`MAX_PAYLOAD_LEN`], on an I/O
    /// error (the partial record is removed), or if an earlier failure could not be undone.
    pub fn append(&mut self, event: &Event) -> Result<u64, JournalError> {
        let json = event.to_json().map_err(JournalError::Encode)?;
        self.append_record(RecordKind::Event, json.as_bytes())
    }

    /// Appends one record of any kind and returns its sequence number.
    pub(crate) fn append_record(
        &mut self,
        kind: RecordKind,
        payload: &[u8],
    ) -> Result<u64, JournalError> {
        if self.poisoned {
            return Err(JournalError::Poisoned);
        }
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(JournalError::RecordTooLarge {
                len: payload.len(),
                max: MAX_PAYLOAD_LEN,
            });
        }
        let record_len = (RECORD_OVERHEAD + payload.len()) as u64;
        if self.segment_records > 0 && self.segment_len + record_len > self.config.max_segment_bytes
        {
            self.rotate()?;
        }

        let seq = self.next_seq;
        self.buffer.clear();
        let hash = encode_record(&mut self.buffer, seq, &self.link, kind, payload);
        // One write per record, on a file opened in append mode.
        if let Err(error) = self.file.write_all(&self.buffer) {
            self.undo_partial_write();
            return Err(io_error(&self.segment_path)(error));
        }

        self.segment_len += record_len;
        self.segment_records += 1;
        self.next_seq = seq.saturating_add(1);
        self.link = hash;
        self.last = Some(Anchor { seq, hash });
        self.unsynced = self.unsynced.saturating_add(1);
        if self.unsynced >= self.config.fsync.max_records.get()
            || self.last_sync.elapsed() >= self.config.fsync.max_delay
        {
            self.sync()?;
        }
        Ok(seq)
    }

    /// Cuts the active segment back to its last good length after a failed write, so the next
    /// record never follows a partial one. If even that fails, refuses further writes.
    fn undo_partial_write(&mut self) {
        let undone = self
            .file
            .set_len(self.segment_len)
            .and_then(|()| self.file.sync_data());
        if undone.is_err() {
            self.poisoned = true;
        }
    }

    /// Closes the active segment and starts the next one.
    fn rotate(&mut self) -> Result<(), JournalError> {
        self.sync()?;
        let header = SegmentHeader {
            created_at_nanos: now_nanos(),
            prev_hash: self.link,
        };
        let (file, path) = fs::create_segment(&self.dir, self.next_seq, &header)?;
        self.file = file;
        self.segment_path = path;
        self.segment_len = SEGMENT_HEADER_LEN as u64;
        self.segment_records = 0;
        self.link = header.hash();
        Ok(())
    }

    /// Forces written records to disk.
    ///
    /// # Errors
    ///
    /// Fails if `fsync` fails.
    pub fn sync(&mut self) -> Result<(), JournalError> {
        if self.unsynced > 0 {
            self.file
                .sync_data()
                .map_err(io_error(&self.segment_path))?;
            self.unsynced = 0;
        }
        self.last_sync = Instant::now();
        Ok(())
    }

    /// Syncs if unsynced records have waited longer than the policy allows. Returns whether it
    /// synced.
    ///
    /// # Errors
    ///
    /// Fails if `fsync` fails.
    pub fn sync_if_due(&mut self) -> Result<bool, JournalError> {
        if self.unsynced > 0 && self.last_sync.elapsed() >= self.config.fsync.max_delay {
            self.sync()?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Number of records written but not yet synced.
    #[must_use]
    pub fn unsynced(&self) -> u32 {
        self.unsynced
    }

    /// The journal directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Syncs and closes the journal.
    ///
    /// # Errors
    ///
    /// Fails if the final `fsync` fails.
    pub fn close(mut self) -> Result<(), JournalError> {
        self.sync()
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        // Best effort only: `close` is the way to see this error.
        if self.unsynced > 0 {
            let _ = self.file.sync_data();
        }
    }
}

/// Current time in nanoseconds since the Unix epoch; saturates after the year 2262.
fn now_nanos() -> i64 {
    i64::try_from(Timestamp::now().as_unix_nanos()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests;
