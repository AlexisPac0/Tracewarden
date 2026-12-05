//! Tampering found on open: moving the evidence aside and recording the break in a new chain.
//!
//! When the newest segment is broken in a way a crash cannot explain, refusing to start would let
//! one flipped byte stop all journaling. Instead every segment moves, as found, into
//! `quarantine/<time>/` (mode 0700), and a new chain starts whose first record (kind 3) names that
//! directory, the last valid record of the old chain and the reason. The break thus lives in the
//! chain itself.

use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr as _;

use serde::Deserialize;
use tw_schema::Timestamp;

use super::Anchor;
use super::error::{Break, JournalError, io_error};
use super::format::Digest;
use super::fs::{self, SegmentFile};

/// Name of the directory, inside the journal directory, that holds quarantined chains.
pub(crate) const QUARANTINE_DIR: &str = "quarantine";

/// How many names to try if a quarantine directory with the same time already exists.
const NAME_ATTEMPTS: u32 = 100;

/// The first record of a chain restarted after tampering, as read back.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Restart {
    /// Where the old chain was moved, relative to the journal directory
    /// (`quarantine/<time>`).
    pub quarantine: String,
    /// The last record of the old chain's newest segment that was still valid, if any.
    pub last_valid: Option<Anchor>,
    /// Why the old chain was set aside: the break found, as text.
    pub reason: String,
}

/// The restart payload as stored: a small JSON object, readable by a person inspecting the
/// files, decoded strictly.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRestart {
    quarantine: String,
    last_seq: Option<u64>,
    last_hash: Option<String>,
    reason: String,
}

impl Restart {
    /// Encodes the payload of a restart record.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let value = serde_json::json!({
            "quarantine": self.quarantine,
            "last_seq": self.last_valid.map(|anchor| anchor.seq),
            "last_hash": self.last_valid.map(|anchor| anchor.hash.to_string()),
            "reason": self.reason,
        });
        // Displaying a `Value` cannot fail, unlike `serde_json::to_vec`.
        value.to_string().into_bytes()
    }

    /// Decodes the payload of a restart record; `None` if it is not a valid one.
    pub(crate) fn decode(payload: &[u8]) -> Option<Self> {
        let stored: StoredRestart = serde_json::from_slice(payload).ok()?;
        let last_valid = match (stored.last_seq, stored.last_hash) {
            (Some(seq), Some(hash)) => Some(Anchor {
                seq,
                hash: Digest::from_str(&hash).ok()?,
            }),
            (None, None) => None,
            _ => return None,
        };
        Some(Self {
            quarantine: stored.quarantine,
            last_valid,
            reason: stored.reason,
        })
    }
}

/// Moves every segment of `dir` into a new quarantine directory and returns its path and its
/// name relative to `dir`.
///
/// The quarantine directories are checked or created with mode 0700 before anything moves.
pub(crate) fn quarantine(
    dir: &Path,
    segments: &[SegmentFile],
) -> Result<(PathBuf, String), JournalError> {
    let root = dir.join(QUARANTINE_DIR);
    fs::ensure_private_dir(&root)?;
    let (target, name) = new_quarantine_dir(&root)?;
    for segment in segments {
        let Some(file_name) = segment.path.file_name() else {
            continue;
        };
        std::fs::rename(&segment.path, target.join(file_name)).map_err(io_error(&segment.path))?;
    }
    fs::sync_dir(&target)?;
    fs::sync_dir(&root)?;
    fs::sync_dir(dir)?;
    Ok((target, format!("{QUARANTINE_DIR}/{name}")))
}

/// Creates `root/<time>` with mode 0700, adding a suffix if that name is taken.
fn new_quarantine_dir(root: &Path) -> Result<(PathBuf, String), JournalError> {
    // RFC 3339 without colons, which some tools mishandle in file names.
    let time = Timestamp::now().to_string().replace(':', "");
    for attempt in 0..NAME_ATTEMPTS {
        let name = if attempt == 0 {
            time.clone()
        } else {
            format!("{time}-{attempt}")
        };
        let path = root.join(&name);
        match fs::create_private_dir(&path) {
            Ok(()) => return Ok((path, name)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(io_error(&path)(error)),
        }
    }
    Err(io_error(root)(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no free quarantine directory name",
    )))
}

/// Logs tampering at error level: it must not go unnoticed. It becomes a TW-SELF-006 alert
/// once alerts exist.
pub(crate) fn log_tampering(found: &Break, quarantine: &Path, last_valid: Option<Anchor>) {
    tracing::error!(
        reason = %found,
        quarantine = %quarantine.display(),
        last_valid_seq = ?last_valid.map(|anchor| anchor.seq),
        "journal: tampering found in the newest segment; every segment was moved to \
         quarantine and a new chain started"
    );
}

#[cfg(test)]
mod tests;
