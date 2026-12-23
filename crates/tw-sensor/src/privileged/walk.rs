//! Going through folders to find programs with more rights, without trusting where anything is.

use std::collections::{BTreeMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nix::dir::{Dir, Type};
use nix::fcntl::{AtFlags, OFlag, openat};
use nix::sys::stat::{FileStat, Mode, SFlag, fstat, fstatat};
use serde::{Deserialize, Serialize};
use tw_program::readable;
use tw_schema::{FileKind, FileMode, FileState, Privilege};

use crate::files::look::hash_all;

/// Deepest folder entered. The kernel holds one handle for each level.
const MAX_DEPTH: usize = 1024;

/// How many files between two pauses.
const BETWEEN_PAUSES: u32 = 500;

const SETUID: u32 = 0o4000;
const SETGID: u32 = 0o2000;

/// A program that has more rights than whoever starts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Found {
    pub(super) state: FileState,
    pub(super) privilege: Privilege,
}

/// One time through some folders.
#[derive(Debug)]
pub(super) struct Walk<'a> {
    /// The folder that paths are from.
    pub(super) root: &'a Path,
    /// Folders that are not entered: another file system begins there.
    pub(super) borders: HashSet<&'a Path>,
    pub(super) stop: &'a AtomicBool,
    /// The first account of a person. Below are those of the system.
    pub(super) first_person: u32,
    /// How long a pause lasts.
    pub(super) pause: Duration,
    /// How many files were looked at.
    pub(super) looked_at: u64,
    /// By path.
    pub(super) found: BTreeMap<String, Found>,
}

impl Walk<'_> {
    fn is_stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Goes through `folder` and `depth` levels below, or all of them.
    pub(super) fn go(&mut self, folder: &Path, depth: Option<usize>) {
        let inside = folder.strip_prefix("/").unwrap_or(folder);
        let opened = OpenOptions::new()
            .read(true)
            .custom_flags((OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW).bits())
            .open(self.root.join(inside));
        // It may not exist here, or be a link to one of the others.
        if let Ok(opened) = opened {
            self.enter(&opened.into(), folder, depth.unwrap_or(MAX_DEPTH));
        }
    }

    fn enter(&mut self, folder: &OwnedFd, path: &Path, depth: usize) {
        // Another handle, as reading the names moves it.
        let Some(names) = folder.try_clone().ok().and_then(|fd| Dir::from_fd(fd).ok()) else {
            return;
        };
        let mut folders: Vec<OsString> = Vec::new();
        for entry in names.into_iter().map_while(Result::ok) {
            if self.is_stopping() {
                return;
            }
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            if name == "." || name == ".." {
                continue;
            }
            self.looked_at += 1;
            if self.looked_at % u64::from(BETWEEN_PAUSES) == 0 && !self.pause.is_zero() {
                std::thread::sleep(self.pause);
            }
            match entry.file_type() {
                Some(Type::Directory) => folders.push(name.to_owned()),
                Some(Type::File) => self.look(folder, path, name),
                // Some file systems do not say.
                None => match fstatat(folder, name, AtFlags::AT_SYMLINK_NOFOLLOW).map(|s| kind(&s))
                {
                    Ok(SFlag::S_IFDIR) => folders.push(name.to_owned()),
                    Ok(SFlag::S_IFREG) => self.look(folder, path, name),
                    _ => {}
                },
                Some(_) => {}
            }
        }
        for name in folders {
            let inside = path.join(&name);
            if self.is_stopping() || self.borders.contains(inside.as_path()) {
                continue;
            }
            if depth == 0 {
                continue;
            }
            let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
            // Removed meanwhile, or swapped for a link.
            let Ok(opened) = openat(folder, name.as_os_str(), flags, Mode::empty()) else {
                continue;
            };
            if fstat(&opened).is_ok_and(|stat| !is_closed(&stat)) {
                self.enter(&opened, &inside, depth - 1);
            }
        }
    }

    fn look(&mut self, folder: &OwnedFd, path: &Path, name: &OsStr) {
        let Ok(stat) = fstatat(folder, name, AtFlags::AT_SYMLINK_NOFOLLOW) else {
            return;
        };
        let Some(privilege) = privilege(folder, name, &stat, self.first_person) else {
            return;
        };
        let path = readable(path.join(name).as_os_str());
        // Unreadable is not harmless: it is told without its hash.
        let sha256 = hash(folder, name, &stat).unwrap_or_default();
        let state = FileState {
            kind: FileKind::File,
            sha256,
            size: u64::try_from(stat.st_size).unwrap_or(0),
            mode: FileMode::new(stat.st_mode),
            uid: stat.st_uid,
            gid: stat.st_gid,
        };
        self.found.insert(path, Found { state, privilege });
    }
}

fn kind(stat: &FileStat) -> SFlag {
    SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT
}

/// Whether only root can enter: what is inside gives nothing to anyone else.
fn is_closed(folder: &FileStat) -> bool {
    let group_enters = folder.st_mode & 0o010 != 0 && folder.st_gid != 0;
    folder.st_uid == 0 && folder.st_mode & 0o001 == 0 && !group_enters
}

/// The rights that the program gives to whoever starts it, if any.
fn privilege(
    folder: &OwnedFd,
    name: &OsStr,
    stat: &FileStat,
    first_person: u32,
) -> Option<Privilege> {
    let mode = stat.st_mode;
    if mode & 0o111 == 0 {
        return None;
    }
    if mode & SETUID != 0 && stat.st_uid < first_person {
        return Some(Privilege::Setuid);
    }
    // Without the right of its group to run it, this bit means something else.
    if mode & SETGID != 0 && mode & 0o010 != 0 && stat.st_gid < first_person {
        return Some(Privilege::Setgid);
    }
    has_capabilities(folder, name).then_some(Privilege::Capabilities)
}

fn has_capabilities(folder: &OwnedFd, name: &OsStr) -> bool {
    // There is no call that takes a folder and a name before Linux 6.13. A link at the end is not followed.
    let path = PathBuf::from(format!("/proc/self/fd/{}", folder.as_raw_fd())).join(name);
    let mut value = [0_u8; 64];
    match rustix::fs::lgetxattr(path, "security.capability", &mut value) {
        Ok(len) => gives_capabilities(value.get(..len).unwrap_or_default()),
        // Longer than any the kernel accepts.
        Err(rustix::io::Errno::RANGE) => true,
        Err(_) => false,
    }
}

/// Whether capabilities, as the kernel keeps them, give anything on this machine: a version, then the ones the
/// program may have, then the root they are for, if it is the one of a container.
fn gives_capabilities(value: &[u8]) -> bool {
    let word = |at: usize| {
        let bytes: [u8; 4] = value.get(at * 4..at * 4 + 4)?.try_into().ok()?;
        Some(u32::from_le_bytes(bytes))
    };
    let Some(version) = word(0).map(|word| word >> 24) else {
        return false;
    };
    // Permitted, then inheritable, for each half of the list.
    let given = [1, 2, 3, 4]
        .into_iter()
        .filter_map(word)
        .any(|half| half != 0);
    let is_of_a_container = version == 3 && word(5).is_some_and(|root| root != 0);
    given && !is_of_a_container
}

fn hash(
    folder: &OwnedFd,
    name: &OsStr,
    stat: &FileStat,
) -> io::Result<Option<tw_schema::alert::Sha256>> {
    let flags = OFlag::O_RDONLY
        | OFlag::O_NOFOLLOW
        | OFlag::O_NONBLOCK
        | OFlag::O_NOCTTY
        | OFlag::O_CLOEXEC;
    let file = File::from(openat(folder.as_fd(), name, flags, Mode::empty())?);
    let meta = file.metadata()?;
    if (meta.dev(), meta.ino()) != (stat.st_dev, stat.st_ino) {
        return Err(io::Error::other("it was swapped while it was looked at"));
    }
    hash_all(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_of_a_container_or_none_give_nothing() {
        let value = |version: u32, words: &[u32]| {
            let mut all = vec![version << 24];
            all.extend(words);
            all.iter()
                .flat_map(|word| word.to_le_bytes())
                .collect::<Vec<u8>>()
        };
        let net_raw = 1 << 13;
        assert!(gives_capabilities(&value(2, &[net_raw, 0, 0, 0])));
        assert!(
            gives_capabilities(&value(2, &[0, 0, 1, 0])),
            "the second half"
        );
        assert!(
            gives_capabilities(&value(2, &[0, net_raw, 0, 0])),
            "inheritable"
        );
        assert!(gives_capabilities(&value(3, &[net_raw, 0, 0, 0, 0])));
        assert!(!gives_capabilities(&value(3, &[net_raw, 0, 0, 0, 100_000])));
        assert!(!gives_capabilities(&value(2, &[0, 0, 0, 0])));
        assert!(!gives_capabilities(&[]) && !gives_capabilities(&[1, 2]));
    }
}
