//! The directory and the file of a socket on Linux: owners, groups and modes.

use std::fs::{self, DirBuilder, Metadata, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;

use nix::sys::socket::getsockopt;
use nix::sys::socket::sockopt::PeerCredentials;
use tw_os::net::UnixStream;

use super::{Peer, SocketError};

/// The device and the inode of a file.
pub(super) type Identity = (u64, u64);

pub(super) fn identity(meta: &Metadata) -> Identity {
    (meta.dev(), meta.ino())
}

pub(super) fn is_socket(meta: &Metadata) -> bool {
    meta.file_type().is_socket()
}

/// Asks the kernel who is at the other end.
pub(super) fn peer(stream: &UnixStream) -> io::Result<Peer> {
    let found = getsockopt(stream, PeerCredentials)?;
    Ok(Peer {
        // 0 when the peer is outside our pid namespace; it is only logged.
        pid: u32::try_from(found.pid()).unwrap_or(0),
        uid: found.uid(),
        gid: found.gid(),
    })
}

/// Sets mode 0660 and, if given, the group `group`.
pub(super) fn give_to(path: &Path, group: Option<u32>) -> Result<(), SocketError> {
    let io_error = |action| {
        move |source| SocketError::Io {
            action,
            path: path.to_path_buf(),
            source,
        }
    };
    // Until these calls the socket has the umask's mode and our group; the 0750 directory
    // and the peer checks guard it meanwhile.
    fs::set_permissions(path, Permissions::from_mode(0o660))
        .map_err(io_error("set the mode of"))?;
    if let Some(gid) = group {
        std::os::unix::fs::chown(path, None, Some(gid)).map_err(io_error("set the group of"))?;
    }
    Ok(())
}

/// Creates the directory with mode 0750 if missing; otherwise checks it without changing it.
pub(super) fn prepare_directory(dir: &Path) -> Result<(), SocketError> {
    let io_error = |action| {
        move |source| SocketError::Io {
            action,
            path: dir.to_path_buf(),
            source,
        }
    };
    match DirBuilder::new().mode(0o750).create(dir) {
        Ok(()) => {
            // The umask may have removed bits; this directory is ours, so set them exactly.
            return fs::set_permissions(dir, Permissions::from_mode(0o750))
                .map_err(io_error("set the mode of"));
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(source) => return Err(io_error("create")(source)),
    }
    check_directory(dir)
}

/// Checks, without changing it, that `dir` is a real directory owned by this process's user,
/// that its group cannot write and others cannot enter: safe to create files in.
pub(crate) fn check_directory(dir: &Path) -> Result<(), SocketError> {
    let meta = fs::symlink_metadata(dir).map_err(|source| SocketError::Io {
        action: "inspect",
        path: dir.to_path_buf(),
        source,
    })?;
    if !meta.file_type().is_dir() {
        return Err(SocketError::NotADirectory(dir.to_path_buf()));
    }
    let expected = nix::unistd::geteuid().as_raw();
    if meta.uid() != expected {
        return Err(SocketError::DirectoryOwner {
            path: dir.to_path_buf(),
            owner: meta.uid(),
            expected,
        });
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o027 != 0 {
        return Err(SocketError::DirectoryTooOpen {
            path: dir.to_path_buf(),
            mode,
        });
    }
    Ok(())
}
