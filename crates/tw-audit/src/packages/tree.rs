//! The files of a machine, opened so that nothing leads out of its root: the disk of another machine,
//! mounted in `/mnt`, has links to `/etc` that mean its own.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;

use nix::errno::Errno;
use nix::fcntl::{OFlag, OpenHow, ResolveFlag, openat2};

/// Largest file read whole: a list of the files of a package.
const MAX_BYTES: u64 = 64 * 1024 * 1024;

pub(super) struct Tree {
    root: OwnedFd,
}

impl Tree {
    pub(super) fn open(root: &Path) -> io::Result<Self> {
        let root = OpenOptions::new()
            .read(true)
            .custom_flags(OFlag::O_DIRECTORY.bits())
            .open(root)?;
        Ok(Self { root: root.into() })
    }

    /// Opens `path`; links to folders are followed as if the root were `/`, and a link at its end is not.
    pub(super) fn at(&self, path: &[u8], flags: OFlag) -> Result<File, Errno> {
        let how = OpenHow::new()
            .flags(flags | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW)
            .resolve(ResolveFlag::RESOLVE_IN_ROOT | ResolveFlag::RESOLVE_NO_MAGICLINKS);
        openat2(&self.root, OsStr::from_bytes(path), how).map(File::from)
    }

    /// The bytes of the file at `path`; `None` if there is none.
    pub(super) fn read(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        let file = match self.at(path.as_bytes(), OFlag::O_RDONLY | OFlag::O_NONBLOCK) {
            Ok(file) => file,
            Err(Errno::ENOENT | Errno::ENOTDIR) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(io::Error::other("it is larger than expected"));
        }
        Ok(Some(bytes))
    }

    /// What moves when the file at `path` is written: its size, and when it was changed.
    pub(super) fn stamp(&self, path: &str) -> Option<(u64, u64, i64, i64)> {
        let file = self.at(path.as_bytes(), OFlag::O_PATH).ok()?;
        let meta = file.metadata().ok()?;
        Some((meta.ino(), meta.len(), meta.ctime(), meta.ctime_nsec()))
    }

    /// The names in the folder at `path`; `None` if there is no such folder.
    pub(super) fn list(&self, path: &str) -> io::Result<Option<Vec<Vec<u8>>>> {
        let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY;
        let folder = match self.at(path.as_bytes(), flags) {
            Ok(folder) => folder,
            Err(Errno::ENOENT | Errno::ENOTDIR) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mut names = Vec::new();
        for entry in nix::dir::Dir::from_fd(folder.into())?.iter() {
            let name = entry?.file_name().to_bytes().to_vec();
            if name != b"." && name != b".." {
                names.push(name);
            }
        }
        names.sort();
        Ok(Some(names))
    }
}
