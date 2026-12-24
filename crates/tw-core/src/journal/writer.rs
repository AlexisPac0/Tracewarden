//! Appending to the journal: rotation, fsync policy and resuming an existing chain.

use std::fs::File;
use std::io::Write as _;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tw_schema::alert::Alert;
use tw_schema::{Event, Timestamp};

use super::error::{Break, JournalError, io_error};
use super::format::{
    Digest, MAX_PAYLOAD_LEN, RECORD_OVERHEAD, RecordKind, SEGMENT_HEADER_LEN, SegmentHeader,
    encode_prune, encode_record,
};
use super::fs::{self, SegmentFile};
use super::quarantine::{self, Restart};
use super::reader::{Stop, Walker};
use super::{Anchor, TornTail};

/// Smallest accepted segment size.
const MIN_SEGMENT_BYTES: u64 = 4096;

/// How often [`Journal::prune_if_due`] prunes when no segment was rotated.
const PRUNE_INTERVAL: Duration = Duration::from_secs(3600);

/// Default retention: 30 days.
const DEFAULT_RETENTION: Duration = Duration::from_secs(30 * 24 * 3600);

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
    /// How long records are kept (default 30 days); `None` keeps everything. Whole segments
    /// are removed, once the segment after them was created longer ago than this.
    pub retention: Option<Duration>,
}

impl Default for JournalConfig {
    fn default() -> Self {
        Self {
            max_segment_bytes: 64 * 1024 * 1024,
            fsync: FsyncPolicy::default(),
            retention: Some(DEFAULT_RETENTION),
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
pub struct OpenReport {
    /// Crashes found at the end of the newest segment and repaired. Each is also logged as a
    /// warning.
    pub crashes: Vec<CrashRepair>,
    /// Tampering found in the newest segment. The old chain was moved to quarantine and a new
    /// one started; this is also logged at error level.
    pub tampered: Option<Tampering>,
}

impl OpenReport {
    /// Whether the journal was found intact, with nothing to report.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.crashes.is_empty() && self.tampered.is_none()
    }
}

/// What a prune removed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Pruned {
    /// Number of segment files removed.
    pub segments: usize,
    /// The last record removed, as recorded by the prune marker; `None` if nothing was removed.
    pub through: Option<Anchor>,
}

/// Tampering found by [`Journal::open`] in the newest segment.
///
/// `open` reads only the newest segment; [`super::verify`] checks the others.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Tampering {
    /// The first break found.
    pub found: Break,
    /// Directory every segment of the old chain was moved to, unchanged.
    pub quarantine: PathBuf,
    /// The last record of the newest segment that was still valid, if any.
    pub last_valid: Option<Anchor>,
}

/// A torn end left by a crash, which [`Journal::open`] removed before writing again.
///
/// The records removed were never complete on disk, so nothing that was synced is lost.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CrashRepair {
    /// The segment that was cut or removed.
    pub segment: PathBuf,
    /// Where the incomplete data started.
    pub offset: u64,
    /// Number of bytes removed.
    pub bytes_removed: u64,
    /// Whether the whole segment was removed, because its header was incomplete.
    pub segment_removed: bool,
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
    /// Number of segment files, kept up to date so status never lists the directory.
    segments: usize,
    unsynced: u32,
    last_sync: Instant,
    poisoned: bool,
    buffer: Vec<u8>,
    /// A segment was rotated since the last prune.
    prune_pending: bool,
    last_prune: Instant,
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
    /// Fails on an invalid configuration, insecure permissions or an I/O error. Damage is not
    /// an error: a crash is repaired and tampering quarantined, both listed in the report.
    /// Expired segments are pruned.
    pub fn open(
        dir: impl AsRef<Path>,
        config: JournalConfig,
    ) -> Result<(Self, OpenReport), JournalError> {
        config.validate()?;
        let dir = dir.as_ref().to_path_buf();
        fs::ensure_private_dir(&dir)?;
        let mut report = OpenReport::default();
        // Each repair removes data, so this ends.
        let journal = loop {
            let segments = fs::list_segments(&dir)?;
            let Some(last) = segments.last() else {
                break Self::create(dir, config)?;
            };
            let mut walker = Walker::tail(last.clone());
            match walk_to_end(&mut walker) {
                Ok(()) => {}
                Err(Stop::Broken(found)) => {
                    let (journal, tampering) =
                        Self::restart_after_tampering(dir, config, &segments, found, walker.last)?;
                    report.tampered = Some(tampering);
                    break journal;
                }
                Err(Stop::Io(error)) => return Err(error),
            }
            match walker.torn_tail.take() {
                Some(torn) => report.crashes.push(repair_torn_tail(&dir, torn)?),
                None => {
                    let mut journal = Self::resume(dir, config, last, walker)?;
                    journal.segments = segments.len();
                    break journal;
                }
            }
        };
        let mut journal = journal;
        journal.prune()?;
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

    /// Moves the old chain to quarantine and starts a new one whose first record says why.
    fn restart_after_tampering(
        dir: PathBuf,
        config: JournalConfig,
        segments: &[SegmentFile],
        found: Break,
        last_valid: Option<Anchor>,
    ) -> Result<(Self, Tampering), JournalError> {
        let (quarantine_path, quarantine_name) = quarantine::quarantine(&dir, segments)?;
        let restart = Restart {
            quarantine: quarantine_name,
            last_valid,
            reason: found.to_string(),
        };
        let mut journal = Self::create(dir, config)?;
        journal.append_record(RecordKind::Restart, &restart.encode())?;
        journal.sync()?;
        quarantine::log_tampering(&found, &quarantine_path, last_valid);
        let tampering = Tampering {
            found,
            quarantine: quarantine_path,
            last_valid,
        };
        Ok((journal, tampering))
    }

    /// Continues an existing chain after the last valid record of its last segment, read to
    /// the end by `walker`.
    fn resume(
        dir: PathBuf,
        config: JournalConfig,
        last: &SegmentFile,
        walker: Walker,
    ) -> Result<Self, JournalError> {
        // Reading to the end opened the segment, so the walker's link is set.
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
        // An empty segment: the last record is the one its header points to.
        journal.last = walker.last.or_else(|| {
            let (_, prev) = walker.start()?;
            let seq = last.first_seq.checked_sub(1).filter(|&seq| seq > 0)?;
            Some(Anchor { seq, hash: prev })
        });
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
            segments: 1,
            unsynced: 0,
            last_sync: Instant::now(),
            poisoned: false,
            buffer: Vec::new(),
            prune_pending: false,
            last_prune: Instant::now(),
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

    /// Appends an alert and returns its sequence number.
    ///
    /// # Errors
    ///
    /// Fails if the alert breaks a limit of `tw.alert/1` (nothing is written), on an I/O error
    /// (the partial record is removed), or if an earlier failure could not be undone.
    pub fn append_alert(&mut self, alert: &Alert) -> Result<u64, JournalError> {
        let json = alert.to_json().map_err(JournalError::Encode)?;
        self.append_record(RecordKind::Alert, json.as_bytes())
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
        let undone = fs::cut(&self.file, &self.segment_path, self.segment_len)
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
        self.segments += 1;
        self.prune_pending = true;
        Ok(())
    }

    /// Removes the segments that have expired now. See [`Journal::prune_at`].
    ///
    /// # Errors
    ///
    /// Fails on an I/O error, or if the prune marker cannot be written.
    pub fn prune(&mut self) -> Result<Pruned, JournalError> {
        self.prune_at(Timestamp::now())
    }

    /// Removes the oldest segments that have expired at `now`, behind a prune marker.
    ///
    /// A segment expires once the segment after it was created longer ago than the retention
    /// window: all its records are older than that. The active segment is never removed.
    /// Before deleting, a prune marker (kind 2) recording the last record removed is appended
    /// and synced, so `verify` can tell retention from deletion by hand. Pruning stops at a
    /// header that cannot be read, keeping it as evidence.
    ///
    /// # Errors
    ///
    /// Fails on an I/O error, or if the prune marker cannot be written.
    pub fn prune_at(&mut self, now: Timestamp) -> Result<Pruned, JournalError> {
        self.prune_pending = false;
        self.last_prune = Instant::now();
        let Some(retention) = self.config.retention else {
            return Ok(Pruned::default());
        };
        let retention = i128::try_from(retention.as_nanos()).unwrap_or(i128::MAX);
        let cutoff = now.as_unix_nanos().saturating_sub(retention);

        let segments = fs::list_segments(&self.dir)?;
        let mut expired = 0;
        let mut through = None;
        for pair in segments.windows(2) {
            let Some(next) = fs::read_header(&pair[1].path)? else {
                break;
            };
            if i128::from(next.created_at_nanos) >= cutoff {
                break;
            }
            expired += 1;
            through = Some(Anchor {
                seq: pair[1].first_seq.saturating_sub(1),
                hash: next.prev_hash,
            });
        }
        let Some(through) = through else {
            return Ok(Pruned::default());
        };
        if !Self::chain_holds(&segments[..=expired])? {
            return Ok(Pruned::default());
        }

        self.append_record(RecordKind::Prune, &encode_prune(&through))?;
        self.sync()?;
        // Oldest first: a crash part way leaves segments the marker still accounts for.
        for segment in &segments[..expired] {
            std::fs::remove_file(&segment.path).map_err(io_error(&segment.path))?;
            self.segments = self.segments.saturating_sub(1);
        }
        fs::sync_dir(&self.dir)?;
        tracing::info!(
            segments = expired,
            through_seq = through.seq,
            "journal: removed expired segments"
        );
        Ok(Pruned {
            segments: expired,
            through: Some(through),
        })
    }

    /// Whether the segments about to be removed, and the first one kept, form a valid chain
    /// whose last segment holds a record.
    ///
    /// Pruning must never erase tampering behind a marker that verifies, and the expiry is
    /// read from the first kept header, which only its first record authenticates. On damage,
    /// nothing is removed and the segments stay as evidence for `verify`.
    fn chain_holds(segments: &[SegmentFile]) -> Result<bool, JournalError> {
        let Some(first_kept) = segments.last() else {
            return Ok(false);
        };
        let mut walker = Walker::unanchored(segments.to_vec());
        match walk_to_end(&mut walker) {
            Ok(()) => {}
            Err(Stop::Broken(found)) => {
                tracing::warn!(
                    reason = %found,
                    "journal: not pruning, the segments to remove do not verify"
                );
                return Ok(false);
            }
            Err(Stop::Io(error)) => return Err(error),
        }
        let kept_has_record = walker
            .last
            .is_some_and(|last| last.seq >= first_kept.first_seq);
        Ok(walker.torn_tail.is_none() && kept_has_record)
    }

    /// Prunes if a segment was rotated since the last prune, or an hour has passed. Returns
    /// what was pruned, or `None` if no prune was due. Call it regularly, as with
    /// [`Journal::sync_if_due`].
    ///
    /// # Errors
    ///
    /// Fails as [`Journal::prune`].
    pub fn prune_if_due(&mut self) -> Result<Option<Pruned>, JournalError> {
        if self.config.retention.is_none()
            || !(self.prune_pending || self.last_prune.elapsed() >= PRUNE_INTERVAL)
        {
            return Ok(None);
        }
        self.prune().map(Some)
    }

    /// Forces written records to disk.
    ///
    /// # Errors
    ///
    /// Fails if `fsync` fails. The journal then refuses further writes and syncs: after a
    /// failed `fsync`, Linux may have dropped the unwritten data and cleared the error, so a
    /// retry could report success for records that never reached the disk. A journal that
    /// refuses writes for any reason never reports a successful sync.
    pub fn sync(&mut self) -> Result<(), JournalError> {
        if self.poisoned {
            return Err(JournalError::Poisoned);
        }
        if self.unsynced > 0 {
            if let Err(error) = self.file.sync_data() {
                self.poisoned = true;
                return Err(io_error(&self.segment_path)(error));
            }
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

    /// The last record written: export it regularly to a place an attacker on this host
    /// cannot rewrite, and check the journal against it with [`super::verify_against`].
    /// `None` for an empty journal.
    ///
    /// The record may not be synced yet; call [`Journal::sync`] first to export a durable one.
    #[must_use]
    pub fn head(&self) -> Option<Anchor> {
        self.last
    }

    /// Number of segment files in the chain.
    #[must_use]
    pub fn segments(&self) -> usize {
        self.segments
    }

    /// Number of records written but not yet synced.
    #[must_use]
    pub fn unsynced(&self) -> u32 {
        self.unsynced
    }

    /// The settings the journal was opened with.
    #[must_use]
    pub fn config(&self) -> &JournalConfig {
        &self.config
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

/// Reads a walk to its end, stopping at the first break.
fn walk_to_end(walker: &mut Walker) -> Result<(), Stop> {
    while walker.next_record()?.is_some() {}
    Ok(())
}

/// Removes a torn end: cuts the segment back to its last complete record, or removes it if
/// its header is incomplete.
fn repair_torn_tail(dir: &Path, torn: TornTail) -> Result<CrashRepair, JournalError> {
    let segment_removed = torn.offset == 0;
    if segment_removed {
        std::fs::remove_file(&torn.segment).map_err(io_error(&torn.segment))?;
        fs::sync_dir(dir)?;
    } else {
        let file = fs::open_for_append(&torn.segment)?;
        fs::cut(&file, &torn.segment, torn.offset)
            .and_then(|()| file.sync_all())
            .map_err(io_error(&torn.segment))?;
    }
    tracing::warn!(
        segment = %torn.segment.display(),
        offset = torn.offset,
        bytes_removed = torn.len,
        segment_removed,
        "journal: removed the incomplete end of a segment left by a crash"
    );
    Ok(CrashRepair {
        segment: torn.segment,
        offset: torn.offset,
        bytes_removed: torn.len,
        segment_removed,
    })
}

/// Current time in nanoseconds since the Unix epoch; saturates after the year 2262.
fn now_nanos() -> i64 {
    i64::try_from(Timestamp::now().as_unix_nanos()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests;
