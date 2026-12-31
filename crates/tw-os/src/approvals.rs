//! The file of what the owner said is normal, which only an administrator writes (ADR 0049).

use std::io;
use std::path::Path;

use tw_schema::approval::Approvals;

use crate::kept::{self, Kept};

/// The approvals, read again when the file changes.
pub type Followed = kept::Followed<Approvals>;

impl Kept for Approvals {
    const MAX_BYTES: usize = Self::MAX_BYTES;

    fn from_json(bytes: &[u8]) -> Result<Self, String> {
        Self::from_json(bytes)
    }

    fn to_json(&self) -> String {
        self.to_json()
    }
}

/// What `path` holds: nothing if there is no such file.
///
/// # Errors
///
/// As [`kept::load`].
pub fn load(path: &Path) -> io::Result<Approvals> {
    kept::load(path)
}

/// Writes `approvals` at `path`, which always holds the old content or the new one, whole.
///
/// # Errors
///
/// Fails if there are too many, or as [`kept::save`].
pub fn save(path: &Path, approvals: &Approvals) -> io::Result<()> {
    if approvals.0.len() > Approvals::MOST {
        let message = format!(
            "there can be {} approvals at most: take some back",
            Approvals::MOST
        );
        return Err(io::Error::other(message));
    }
    kept::save(path, approvals)
}
