//! The files of a machine, opened so that nothing leads out of its root: the disk of another machine,
//! mounted in `/mnt`, has links to `/etc` that mean its own.

use std::ffi::OsStr;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read as _};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;

use nix::errno::Errno;
use nix::fcntl::{OFlag, OpenHow, ResolveFlag, openat2};

/// Largest file read whole: a list of the files of a package.
const MAX_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct Tree {
    root: OwnedFd,
}

impl Tree {
    pub(crate) fn open(root: &Path) -> io::Result<Self> {
        let root = OpenOptions::new()
            .read(true)
            .custom_flags(OFlag::O_DIRECTORY.bits())
            .open(root)?;
        Ok(Self { root: root.into() })
    }

    /// Opens `path`; links to folders are followed as if the root were `/`, and a link at its end is not.
    pub(crate) fn at(&self, path: &[u8], flags: OFlag) -> Result<File, Errno> {
        self.resolve(path, flags | OFlag::O_NOFOLLOW)
    }

    fn resolve(&self, path: &[u8], flags: OFlag) -> Result<File, Errno> {
        let how = OpenHow::new()
            .flags(flags | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_IN_ROOT | ResolveFlag::RESOLVE_NO_MAGICLINKS);
        openat2(&self.root, OsStr::from_bytes(path), how).map(File::from)
    }

    /// Holds what is at `path` without opening it, links followed; `None` if there is nothing.
    fn hold(&self, path: &[u8]) -> io::Result<Option<File>> {
        match self.resolve(path, OFlag::O_PATH) {
            Ok(held) => Ok(Some(held)),
            // A link that leads nowhere, or to itself.
            Err(Errno::ENOENT | Errno::ENOTDIR | Errno::ELOOP) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// The bytes of the ordinary file at `path`, links followed; `None` if there is none.
    ///
    /// A user who puts a link to a device there has nothing opened: some act on it.
    pub(crate) fn file(&self, path: &[u8], most: u64) -> io::Result<Option<Vec<u8>>> {
        let Some(held) = self.hold(path)? else {
            return Ok(None);
        };
        if !held.metadata()?.is_file() {
            return Ok(None);
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags((OFlag::O_NONBLOCK | OFlag::O_NOCTTY).bits())
            .open(format!("/proc/self/fd/{}", held.as_raw_fd()))?;
        let mut bytes = Vec::new();
        file.take(most + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > most {
            return Err(io::Error::other("it is larger than expected"));
        }
        Ok(Some(bytes))
    }

    /// What is at `path`, a link at its end followed or not; `None` if there is nothing, or if it cannot be known.
    pub(crate) fn meta(&self, path: &[u8], is_followed: bool) -> Option<Metadata> {
        if is_followed {
            self.hold(path).ok()??.metadata().ok()
        } else {
            self.at(path, OFlag::O_PATH).ok()?.metadata().ok()
        }
    }

    /// Where `path` really is on the machine once every link is followed; `None` if there is nothing.
    pub(crate) fn real(&self, path: &[u8]) -> Option<Vec<u8>> {
        let place = |fd: i32| fs::read_link(format!("/proc/self/fd/{fd}")).ok();
        let held = self.hold(path).ok()??;
        let (root, path) = (place(self.root.as_raw_fd())?, place(held.as_raw_fd())?);
        let inside = path.strip_prefix(&root).ok()?;
        let mut real = b"/".to_vec();
        real.extend(inside.as_os_str().to_owned().into_vec());
        Some(real)
    }

    /// The bytes of the file at `path`; `None` if there is none.
    pub(crate) fn read(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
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
    pub(crate) fn stamp(&self, path: &str) -> Option<(u64, u64, i64, i64)> {
        let file = self.at(path.as_bytes(), OFlag::O_PATH).ok()?;
        let meta = file.metadata().ok()?;
        Some((meta.ino(), meta.len(), meta.ctime(), meta.ctime_nsec()))
    }

    /// The names in the folder at `path`; `None` if there is no such folder.
    pub(crate) fn list(&self, path: &str) -> io::Result<Option<Vec<Vec<u8>>>> {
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
