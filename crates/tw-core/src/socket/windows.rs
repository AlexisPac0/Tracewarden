//! The directory and the file of a socket on Windows: the access list of the directory, which the file inherits, says who may connect.

use std::fs::{self, Metadata};
use std::io;
use std::os::windows::fs::MetadataExt as _;
use std::path::Path;

use tw_os::access;
use tw_os::net::UnixStream;

use super::{Peer, SocketError};

/// When a file was made. Windows gives a number to files too, that the standard library does not read yet.
pub(super) type Identity = u64;

/// Set on a file that stands for something else: a link, or a socket.
const REPARSE_POINT: u32 = 0x400;

pub(super) fn identity(meta: &Metadata) -> Identity {
    meta.creation_time()
}

pub(super) fn is_socket(meta: &Metadata) -> bool {
    let kind = meta.file_type();
    meta.file_attributes() & REPARSE_POINT != 0 && !kind.is_symlink() && !kind.is_dir()
}

/// Nobody in particular: see [`Peer`].
#[expect(clippy::unnecessary_wraps, reason = "it can fail on Linux")]
pub(super) fn peer(_: &UnixStream) -> io::Result<Peer> {
    Ok(Peer {
        pid: 0,
        uid: 0,
        gid: 0,
    })
}

/// Nothing to do: the file has the access list of its directory.
#[expect(clippy::unnecessary_wraps, reason = "it can fail on Linux")]
pub(super) fn give_to(_: &Path, _: Option<u32>) -> Result<(), SocketError> {
    Ok(())
}

/// Creates the directory for us alone if missing; otherwise checks it without changing it.
pub(super) fn prepare_directory(dir: &Path) -> Result<(), SocketError> {
    let io_error = |action| {
        move |source| SocketError::Io {
            action,
            path: dir.to_path_buf(),
            source,
        }
    };
    match fs::create_dir(dir) {
        Ok(()) => access::make_private(dir).map_err(io_error("set the access list of")),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => check_directory(dir),
        Err(source) => Err(io_error("create")(source)),
    }
}

/// Checks, without changing it, that `dir` is a real directory where nobody but the administrators and us can put or remove a file.
///
/// Those who may only write to the files in it were chosen by the installation: they are the ones who may connect.
pub(crate) fn check_directory(dir: &Path) -> Result<(), SocketError> {
    let io_error = |source| SocketError::Io {
        action: "inspect",
        path: dir.to_path_buf(),
        source,
    };
    let meta = fs::symlink_metadata(dir).map_err(io_error)?;
    if !meta.file_type().is_dir() {
        return Err(SocketError::NotADirectory(dir.to_path_buf()));
    }
    match access::stranger_who_writes(dir).map_err(io_error)? {
        None => Ok(()),
        Some(stranger) => Err(SocketError::DirectoryNotPrivate {
            path: stranger.path,
            who: stranger.who,
        }),
    }
}
