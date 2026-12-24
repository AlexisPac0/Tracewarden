//! Private files on Linux: modes, set explicitly.

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

use crate::journal::error::{JournalError, io_error};

/// Mode of the journal directory and of quarantine directories.
const DIR_MODE: u32 = 0o700;

/// Mode of segment files.
const FILE_MODE: u32 = 0o600;

/// Creates a new directory with mode 0700. Fails with `AlreadyExists` if the path exists.
pub(crate) fn create_private_dir(dir: &Path) -> io::Result<()> {
    DirBuilder::new().mode(DIR_MODE).create(dir)?;
    // Set explicitly: the mode given at creation is reduced by the umask.
    fs::set_permissions(dir, Permissions::from_mode(DIR_MODE))
}

/// Checks that `dir` is a real directory (not a symbolic link) with no group or other access.
pub(crate) fn check_private_dir(dir: &Path) -> Result<(), JournalError> {
    let metadata = fs::symlink_metadata(dir).map_err(io_error(dir))?;
    if !metadata.file_type().is_dir() {
        return Err(JournalError::NotRegular {
            path: dir.to_path_buf(),
        });
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(JournalError::InsecureDirectory {
            path: dir.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

/// Opens with `options` a file made with mode 0600.
pub(super) fn create_file(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    options.mode(FILE_MODE).open(path)
}

/// Sets the mode exactly: the one given at creation is reduced by the umask.
pub(super) fn close_to_others(file: &File) -> io::Result<()> {
    file.set_permissions(Permissions::from_mode(FILE_MODE))
}

/// Cuts `file`, open at `path`, to `len` bytes.
pub(crate) fn cut(file: &File, _: &Path, len: u64) -> io::Result<()> {
    file.set_len(len)
}

/// Makes the directory's entries (created, renamed or removed files) durable.
pub(crate) fn sync_dir(dir: &Path) -> Result<(), JournalError> {
    File::open(dir)
        .and_then(|handle| handle.sync_all())
        .map_err(io_error(dir))
}
