//! The machine a check looks at: its files, under a root.

use std::ffi::OsString;
use std::fs::{self, Metadata, OpenOptions};
use std::io::{self, Read as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use nix::fcntl::OFlag;

use crate::Outcome;

/// Largest file read, in bytes: no file a check reads comes close.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Where the files of the machine are: `/`, or a folder that looks like one in tests.
#[derive(Debug, Clone)]
pub struct Machine {
    root: PathBuf,
    root_uid: u32,
}

/// Why a check could not read what it needs. It becomes [`Outcome::Unknown`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unreadable(String);

impl std::fmt::Display for Unreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<Unreadable> for Outcome {
    fn from(Unreadable(reason): Unreadable) -> Self {
        Self::Unknown { reason }
    }
}

impl Unreadable {
    pub(crate) fn because(reason: String) -> Self {
        Self(reason)
    }

    fn new(path: &str, error: &io::Error) -> Self {
        Self(match error.kind() {
            io::ErrorKind::PermissionDenied => format!("only root can read {path}"),
            _ => format!("cannot read {path}: {error}"),
        })
    }
}

/// `Ok(None)` for something that is not there, which is an answer; an error otherwise.
fn found<T>(path: &str, result: io::Result<T>) -> Result<Option<T>, Unreadable> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(Unreadable::new(path, &error)),
    }
}

impl Machine {
    /// This machine.
    #[must_use]
    pub fn this() -> Self {
        Self::at(Path::new("/"))
    }

    /// The machine whose files are under `root`.
    #[must_use]
    pub fn at(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            root_uid: fs::metadata(root).map_or(0, |meta| meta.uid()),
        }
    }

    /// The folder its files are in.
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    /// The uid of root on the machine: who owns `/`. In a test, whoever runs it.
    pub(crate) fn root_uid(&self) -> u32 {
        self.root_uid
    }

    /// The same machine, whose root is another user than whoever runs the test.
    #[cfg(test)]
    pub(crate) fn with_another_root(mut self) -> Self {
        self.root_uid = self.root_uid.wrapping_add(1);
        self
    }

    /// `path`, an absolute path on the machine, as a path here.
    fn path(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    /// The text of the file at `path`; `None` if there is none. Bytes that are not UTF-8 are
    /// replaced: checks look for ASCII words.
    pub(crate) fn read(&self, path: &str) -> Result<Option<String>, Unreadable> {
        let open = OpenOptions::new()
            .read(true)
            // Opening a pipe would wait for a writer.
            .custom_flags(OFlag::O_NONBLOCK.bits())
            .open(self.path(path));
        let Some(file) = found(path, open)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        file.take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| Unreadable::new(path, &error))?;
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Err(Unreadable(format!("{path} is larger than expected")));
        }
        Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
    }

    /// What `path` is, without following a link; `None` if there is nothing.
    pub(crate) fn inspect(&self, path: &str) -> Result<Option<Metadata>, Unreadable> {
        found(path, fs::symlink_metadata(self.path(path)))
    }

    /// Where the link at `path` leads, as it is written; `None` if it is not one, or cannot be read.
    pub(crate) fn link(&self, path: &str) -> Option<String> {
        let target = fs::read_link(self.path(path)).ok()?;
        Some(target.to_string_lossy().into_owned())
    }

    /// The names in the folder at `path`, sorted; `None` if there is no such folder.
    pub(crate) fn list(&self, path: &str) -> Result<Option<Vec<OsString>>, Unreadable> {
        let Some(entries) = found(path, fs::read_dir(self.path(path)))? else {
            return Ok(None);
        };
        let mut names = entries
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<io::Result<Vec<_>>>()
            .map_err(|error| Unreadable::new(path, &error))?;
        names.sort();
        Ok(Some(names))
    }
}
