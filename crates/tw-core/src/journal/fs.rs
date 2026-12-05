//! Files and directories of the journal, with their permissions.
//!
//! The directory is 0700 and segments are 0600, set explicitly so the umask can neither loosen
//! nor break them. Only the `tracewarden` user and root can create entries in a 0700 directory,
//! and new segments are created with `O_CREAT | O_EXCL`, so a planted file or symbolic link is
//! never followed.

use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use super::error::{JournalError, io_error};
use super::format::{SEGMENT_HEADER_LEN, SegmentHeader};

/// Mode of the journal directory and of quarantine directories.
pub(crate) const DIR_MODE: u32 = 0o700;

/// Mode of segment files.
pub(crate) const FILE_MODE: u32 = 0o600;

const SEGMENT_EXTENSION: &str = "twj";

/// A segment file found in the journal directory.
#[derive(Debug, Clone)]
pub(crate) struct SegmentFile {
    /// Sequence number of its first record, from the file name.
    pub(crate) first_seq: u64,
    pub(crate) path: PathBuf,
}

/// Path of the segment whose first record has sequence number `first_seq`.
pub(crate) fn segment_path(dir: &Path, first_seq: u64) -> PathBuf {
    dir.join(format!("{first_seq:020}.{SEGMENT_EXTENSION}"))
}

/// Reads the first sequence number from a segment file name, or `None` for any other name.
fn parse_segment_name(name: &OsStr) -> Option<u64> {
    let stem = name.to_str()?.strip_suffix(".twj")?;
    if stem.len() != 20 || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    stem.parse().ok()
}

/// Creates `dir` with mode 0700, or checks that the existing one is private.
pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), JournalError> {
    match DirBuilder::new().mode(DIR_MODE).create(dir) {
        Ok(()) => fs::set_permissions(dir, Permissions::from_mode(DIR_MODE)).map_err(io_error(dir)),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => check_private_dir(dir),
        Err(error) => Err(io_error(dir)(error)),
    }
}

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

/// Lists the segment files of `dir`, oldest first. Other names are ignored; a segment name
/// that is not a regular file (a symbolic link, a directory) is refused.
pub(crate) fn list_segments(dir: &Path) -> Result<Vec<SegmentFile>, JournalError> {
    let mut segments = Vec::new();
    for entry in fs::read_dir(dir).map_err(io_error(dir))? {
        let entry = entry.map_err(io_error(dir))?;
        let Some(first_seq) = parse_segment_name(&entry.file_name()) else {
            continue;
        };
        let path = entry.path();
        // `DirEntry::file_type` does not follow symbolic links.
        if !entry.file_type().map_err(io_error(&path))?.is_file() {
            return Err(JournalError::NotRegular { path });
        }
        segments.push(SegmentFile { first_seq, path });
    }
    segments.sort_by_key(|segment| segment.first_seq);
    Ok(segments)
}

/// Creates a new segment with mode 0600, writes and syncs its header, then syncs `dir`.
///
/// Fails if the file already exists. On failure, a partly written file is removed.
pub(crate) fn create_segment(
    dir: &Path,
    first_seq: u64,
    header: &SegmentHeader,
) -> Result<(File, PathBuf), JournalError> {
    let path = segment_path(dir, first_seq);
    let mut file = OpenOptions::new()
        .append(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(&path)
        .map_err(io_error(&path))?;
    let written = file
        .set_permissions(Permissions::from_mode(FILE_MODE))
        .and_then(|()| file.write_all(&header.encode()))
        .and_then(|()| file.sync_all());
    if let Err(error) = written {
        // Best effort: the error being reported matters more than a leftover file, which the
        // next open would find torn and remove.
        let _ = fs::remove_file(&path);
        return Err(io_error(&path)(error));
    }
    sync_dir(dir)?;
    Ok((file, path))
}

/// Reads the header of a segment; `None` if the file is too short or the header is invalid.
pub(crate) fn read_header(path: &Path) -> Result<Option<SegmentHeader>, JournalError> {
    let mut file = File::open(path).map_err(io_error(path))?;
    let mut bytes = [0_u8; SEGMENT_HEADER_LEN];
    match io::Read::read_exact(&mut file, &mut bytes) {
        Ok(()) => Ok(SegmentHeader::decode(&bytes).ok()),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(error) => Err(io_error(path)(error)),
    }
}

/// Opens an existing segment for appending, refusing anything but a regular file.
pub(crate) fn open_for_append(path: &Path) -> Result<File, JournalError> {
    let metadata = fs::symlink_metadata(path).map_err(io_error(path))?;
    if !metadata.file_type().is_file() {
        return Err(JournalError::NotRegular {
            path: path.to_path_buf(),
        });
    }
    OpenOptions::new()
        .append(true)
        .open(path)
        .map_err(io_error(path))
}

/// Makes the directory's entries (created, renamed or removed files) durable.
pub(crate) fn sync_dir(dir: &Path) -> Result<(), JournalError> {
    File::open(dir)
        .and_then(|handle| handle.sync_all())
        .map_err(io_error(dir))
}
