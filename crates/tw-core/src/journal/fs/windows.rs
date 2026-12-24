//! Private files on Windows: the access list of the directory, which what is in it inherits (ADR 0031).

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

use tw_os::access;

use crate::journal::error::{JournalError, io_error};

/// Creates a new directory for the administrators and us. Fails with `AlreadyExists` if the path exists.
pub(crate) fn create_private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir(dir)?;
    // What a directory inherits is enough if the one above is private.
    match access::stranger(dir)? {
        None => Ok(()),
        Some(_) => access::make_private(dir),
    }
}

/// Checks that `dir` is a real directory (not a link) where only the administrators and us have a right.
pub(crate) fn check_private_dir(dir: &Path) -> Result<(), JournalError> {
    let metadata = fs::symlink_metadata(dir).map_err(io_error(dir))?;
    if !metadata.file_type().is_dir() {
        return Err(JournalError::NotRegular {
            path: dir.to_path_buf(),
        });
    }
    match access::stranger(dir).map_err(io_error(dir))? {
        None => Ok(()),
        Some(stranger) => Err(JournalError::OpenToOthers {
            path: dir.to_path_buf(),
            who: stranger.who,
        }),
    }
}

pub(super) fn create_file(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    options.open(path)
}

/// Nothing to do: the file has the access list of its directory.
#[expect(clippy::unnecessary_wraps, reason = "it can fail on Linux")]
pub(super) fn close_to_others(_: &File) -> io::Result<()> {
    Ok(())
}

/// Cuts `file`, open at `path`, to `len` bytes. A file open to append can only grow, so it is opened once more.
pub(crate) fn cut(_: &File, path: &Path, len: u64) -> io::Result<()> {
    OpenOptions::new().write(true).open(path)?.set_len(len)
}

/// Nothing to do: NTFS keeps a journal of the entries of its directories, and gives no way to wait for it.
#[expect(clippy::unnecessary_wraps, reason = "it can fail on Linux")]
pub(crate) fn sync_dir(_: &Path) -> Result<(), JournalError> {
    Ok(())
}
