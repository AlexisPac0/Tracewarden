//! Where the sensor remembers what it saw, between two runs.

#[cfg_attr(unix, path = "store/linux.rs")]
#[cfg_attr(windows, path = "store/windows.rs")]
mod system;

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use tw_os::places;

/// Where it is by default. Not inside the directory of the unprivileged `tw-core`, which could swap a directory in it for a link and have root
/// write elsewhere.
pub const DEFAULT_STATE_DIR: &str = places::SENSOR_STATE;

/// Why the state directory cannot be used.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// A system call failed.
    #[error("cannot {action} {}: {source}", path.display())]
    Io {
        /// What was attempted.
        action: &'static str,
        /// On which path.
        path: PathBuf,
        /// The error.
        source: io::Error,
    },
    /// Someone else could change what is in the directory, or swap it for another.
    #[error("{} is not safe to keep state in: {reason}", path.display())]
    Unsafe {
        /// The directory at fault: the state directory or one above it.
        path: PathBuf,
        /// What is wrong with it.
        reason: &'static str,
    },
}

/// The directory where the sensor remembers what it saw, checked once when it is opened.
#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
}

fn error(action: &'static str, path: &Path) -> impl FnOnce(io::Error) -> StoreError + use<> {
    let path = path.to_path_buf();
    move |source| StoreError::Io {
        action,
        path,
        source,
    }
}

impl Store {
    /// Opens `dir`, creating it for this user alone if it is missing.
    ///
    /// The sensor runs with all the rights and writes there, so nobody else may be able to change the
    /// directory, or to swap one above it for a link to somewhere else.
    ///
    /// # Errors
    ///
    /// Fails if the directory cannot be created, or is not safe.
    pub fn open(dir: &Path) -> Result<Self, StoreError> {
        let dir = system::open(dir)?;
        Ok(Self { dir })
    }

    /// What the file `name` holds; `None` if there is none.
    ///
    /// # Errors
    ///
    /// Fails if it cannot be read, or holds more than `max` bytes.
    pub(crate) fn read(&self, name: &str, max: usize) -> io::Result<Option<Vec<u8>>> {
        let file = match File::open(self.dir.join(name)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut bytes = Vec::new();
        // One byte past the limit, to tell a longer file.
        file.take(max as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > max {
            return Err(io::Error::other("it is larger than expected"));
        }
        Ok(Some(bytes))
    }

    /// Replaces what the file `name` holds. It always holds the old content or the new one, whole.
    ///
    /// # Errors
    ///
    /// Fails if it cannot be written.
    pub(crate) fn replace(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let new = self.dir.join(format!("{name}.new"));
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        let mut file = system::private(&mut options).open(&new)?;
        file.write_all(bytes)?;
        // On disk before it gets its name: a power cut must not leave an empty file.
        file.sync_all()?;
        fs::rename(&new, self.dir.join(name))
    }

    /// The path of the file `name`, for messages.
    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}
