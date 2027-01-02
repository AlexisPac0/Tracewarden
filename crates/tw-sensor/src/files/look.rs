//! Looking at one file, without trusting where it is.
//!
//! A user owns their home and can plant anything in it: a link to a file of root, a pipe that never
//! answers, another file system that lies. So there a path is opened by the kernel with
//! `openat2(2)`, which refuses to follow any link, to leave the home or to enter another file
//! system. Everywhere, only ordinary files are read, up to a limit, and never waited for.

use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read as _};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::thread;
use std::time::Duration;

use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{OFlag, OpenHow, ResolveFlag, openat2, readlinkat};
use sha2::{Digest as _, Sha256};
use tw_schema::{FileKind, FileMode, FileState};

use super::known::{Seen, Stamp};

/// Largest file hashed. None of those watched comes close.
const MAX_HASHED_BYTES: u64 = 8 * 1024 * 1024;

/// How many times a file that is being replaced or written is looked at again.
const SWAPS: usize = 20;

/// How long between two of them: on a busy machine, whoever replaces it may be stopped in the middle.
const SWAP: Duration = Duration::from_millis(5);

/// A folder that files are looked for in, and how far it is trusted.
#[derive(Debug)]
pub(crate) struct Place {
    folder: File,
    device: u64,
    resolve: ResolveFlag,
}

impl Place {
    /// The system's own folders, where only root writes.
    pub(super) fn system(root: &Path) -> io::Result<Self> {
        Self::open(root, ResolveFlag::RESOLVE_NO_MAGICLINKS)
    }

    /// The home of a user, who writes what they like in it.
    pub(crate) fn home(home: &Path) -> io::Result<Self> {
        let resolve = ResolveFlag::RESOLVE_BENEATH
            | ResolveFlag::RESOLVE_NO_SYMLINKS
            | ResolveFlag::RESOLVE_NO_MAGICLINKS
            | ResolveFlag::RESOLVE_NO_XDEV;
        Self::open(home, resolve)
    }

    fn open(folder: &Path, resolve: ResolveFlag) -> io::Result<Self> {
        let folder = OpenOptions::new()
            .read(true)
            .custom_flags((OFlag::O_PATH | OFlag::O_DIRECTORY).bits())
            .open(folder)?;
        Ok(Self {
            device: folder.metadata()?.dev(),
            folder,
            resolve,
        })
    }

    /// The file system it is on.
    pub(super) fn device(&self) -> u64 {
        self.device
    }

    /// Opens `path`. A link at its end is not followed.
    pub(crate) fn at(&self, path: &Path, flags: OFlag) -> Result<OwnedFd, Errno> {
        let flags = flags | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let how = OpenHow::new().flags(flags).resolve(self.resolve);
        openat2(&self.folder, path, how)
    }

    /// The names in the folder at `path`, sorted; those that are not UTF-8 are left out.
    pub(crate) fn list(&self, path: &Path) -> Result<Vec<String>, Errno> {
        let path = if path.as_os_str().is_empty() {
            Path::new(".")
        } else {
            path
        };
        let folder = self.at(path, OFlag::O_RDONLY | OFlag::O_DIRECTORY)?;
        let mut names = Vec::new();
        for entry in Dir::from_fd(folder)?.iter() {
            if let Ok(name) = entry?.file_name().to_str() {
                if name != "." && name != ".." {
                    names.push(name.to_owned());
                }
            }
        }
        names.sort();
        Ok(names)
    }

    /// What `path` is; `None` if there is nothing. It is read only if it moved since `before`.
    pub(super) fn look(&self, path: &Path, before: Option<&Seen>) -> io::Result<Option<Seen>> {
        for _ in 0..SWAPS {
            match self.look_once(path, before, true) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => thread::sleep(SWAP),
                seen => return seen,
            }
        }
        // It never stops moving, or its file system does not count names and always says 0.
        let seen = self.look_once(path, before, false)?;
        Ok(seen.map(|seen| seen.or_the_old_one(before)))
    }

    fn look_once(
        &self,
        path: &Path,
        before: Option<&Seen>,
        is_sure: bool,
    ) -> io::Result<Option<Seen>> {
        // Holds the file without opening it: a pipe or a device is not disturbed.
        let held = match self.at(path, OFlag::O_PATH) {
            Ok(held) => File::from(held),
            Err(Errno::ENOENT | Errno::ENOTDIR) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let meta = held.metadata()?;
        let stamp = stamp(&meta);
        if let Some(before) = before.filter(|before| before.stamp == stamp) {
            return Ok(Some(*before));
        }
        let kind = kind(&meta);
        let (sha256, size) = match kind {
            FileKind::File => (self.hash(path, &meta)?, meta.len()),
            FileKind::Link => {
                let target = readlinkat(&held, "")?;
                (Some(hash_of(target.as_bytes())), meta.len())
            }
            // The size of a folder moves with what is in it.
            FileKind::Folder | FileKind::Other => (None, 0),
        };
        if is_sure {
            // When another takes its name, the old one can still be opened for an instant, and has just lost its name.
            let after = held.metadata()?;
            if after.nlink() == 0 || self::stamp(&after) != stamp {
                return Err(swapped());
            }
        }
        let state = FileState {
            kind,
            sha256,
            size,
            mode: FileMode::new(meta.mode()),
            uid: meta.uid(),
            gid: meta.gid(),
        };
        Ok(Some(Seen { state, stamp }))
    }

    /// The hash of the ordinary file that `meta` describes; `None` if it is too large. A file
    /// written while it is read has another stamp the next time, and is then read again.
    fn hash(&self, path: &Path, meta: &Metadata) -> io::Result<Option<tw_schema::alert::Sha256>> {
        let flags = OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_NOCTTY;
        let file = File::from(self.at(path, flags)?);
        let opened = file.metadata()?;
        if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
            return Err(swapped());
        }
        hash_all(file)
    }
}

/// As a call that a signal cut short: it is to be done again.
fn swapped() -> io::Error {
    let why = "it was swapped while it was looked at";
    io::Error::new(io::ErrorKind::Interrupted, why)
}

/// The hash of all that `file` holds; `None` if it is too large.
pub(crate) fn hash_all(file: File) -> io::Result<Option<tw_schema::alert::Sha256>> {
    let mut hasher = Sha256::new();
    let mut file = file.take(MAX_HASHED_BYTES + 1);
    let mut chunk = [0_u8; 16 * 1024];
    let mut total = 0;
    loop {
        let len = match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(len) => len,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        hasher.update(&chunk[..len]);
        total += len as u64;
    }
    let whole = total <= MAX_HASHED_BYTES;
    Ok(whole.then(|| tw_schema::alert::Sha256::from_bytes(hasher.finalize().into())))
}

fn hash_of(bytes: &[u8]) -> tw_schema::alert::Sha256 {
    tw_schema::alert::Sha256::from_bytes(Sha256::digest(bytes).into())
}

fn kind(meta: &Metadata) -> FileKind {
    let kind = meta.file_type();
    if kind.is_file() {
        FileKind::File
    } else if kind.is_dir() {
        FileKind::Folder
    } else if kind.is_symlink() {
        FileKind::Link
    } else {
        FileKind::Other
    }
}

fn stamp(meta: &Metadata) -> Stamp {
    Stamp {
        inode: meta.ino(),
        size: meta.len(),
        mode: meta.mode(),
        uid: meta.uid(),
        gid: meta.gid(),
        modified: (meta.mtime(), meta.mtime_nsec()),
        changed: (meta.ctime(), meta.ctime_nsec()),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    /// Whoever saves a file well writes a new one, then gives it the name of the old one: for an instant, the old one is still there, and already changed.
    #[test]
    fn a_file_that_is_being_replaced_is_the_old_one_or_the_new_one() {
        let dir = tempfile::tempdir().unwrap();
        let (new, path) = (dir.path().join("new"), dir.path().join("x"));
        std::fs::write(&path, "the first").unwrap();
        let place = Place::system(dir.path()).unwrap();
        let is_over = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for turn in 0..5_000 {
                    std::fs::write(&new, turn.to_string()).unwrap();
                    std::fs::rename(&new, &path).unwrap();
                }
                is_over.store(true, Ordering::SeqCst);
            });
            let mut before: Option<Seen> = None;
            let mut looks = 0;
            while !is_over.load(Ordering::SeqCst) {
                let seen = place.look(Path::new("x"), before.as_ref());
                let seen = seen.unwrap().expect("it always has a name");
                looks += 1;
                if let Some(before) = before.filter(|before| before.stamp != seen.stamp) {
                    assert_ne!(before.state, seen.state, "after {looks} looks");
                }
                before = Some(seen);
            }
            assert!(looks > 0);
        });
    }

    #[test]
    fn a_file_of_which_only_the_times_moved_is_still_the_one_before() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| {
            std::fs::write(dir.path().join(name), text).unwrap();
            let place = Place::system(dir.path()).unwrap();
            place.look(Path::new(name), None).unwrap().unwrap()
        };
        let before = write("x", "the first");
        let mut slow = before;
        slow.stamp.changed.0 += 1;
        assert_eq!(slow.or_the_old_one(Some(&before)), before);
        assert_eq!(slow.or_the_old_one(None), slow);
        let other = write("y", "the first");
        assert_eq!(other.or_the_old_one(Some(&before)), other);
        let written = write("x", "another");
        assert_eq!(written.or_the_old_one(Some(&before)), written);
    }
}
