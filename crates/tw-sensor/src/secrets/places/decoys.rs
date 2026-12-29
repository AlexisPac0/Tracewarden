//! The decoys of a home: the few names they may have, and the mark that says which are (ADR 0056).

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use nix::errno::Errno;
use nix::fcntl::OFlag;
use tw_deception::{MOST_BYTES, is_decoy};
use tw_os::secrets::DECOYS;
use tw_schema::Secret;

use super::{FileId, HOME, Look, MAX_FILES, MAX_NAMES};

/// When a file was last changed, and its size: it is read again only if they are others.
type Stamp = (i64, i64, u64);

/// The files that have the name of a decoy, and whether each is one.
pub(super) type Called = HashMap<FileId, (Stamp, bool)>;

impl Look<'_> {
    /// Watches the decoys of the home, and of its folders that are not hidden. `before` is what was read the last time.
    pub(super) fn decoys(&mut self, before: &Called) {
        let names = self.place.list(Path::new(HOME)).unwrap_or_default();
        let shown = names.iter().filter(|name| !name.starts_with('.'));
        let folders = shown.take(MAX_NAMES).map(|name| format!("{name}/"));
        for folder in std::iter::once(String::new()).chain(folders) {
            for name in DECOYS {
                let path = format!("{folder}{name}");
                match self.decoy(&path, before) {
                    Ok(true) => {}
                    // The others are not there either.
                    Ok(false) => break,
                    Err(error) => self.hide(&path, &error),
                }
            }
        }
    }

    /// Watches the file at `path` if it is a decoy. Returns whether its folder is one.
    fn decoy(&mut self, path: &str, before: &Called) -> io::Result<bool> {
        let held = match self.place.at(Path::new(path), OFlag::O_PATH) {
            Ok(held) => File::from(held),
            Err(Errno::ENOENT) => return Ok(true),
            // Not a folder, a link to one, or one of another disk: the command puts none there.
            Err(Errno::ENOTDIR | Errno::ELOOP | Errno::EXDEV) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let meta = held.metadata()?;
        if !meta.is_file() || meta.len() > MOST_BYTES {
            return Ok(true);
        }
        let id = (meta.dev(), meta.ino());
        let stamp = (meta.mtime(), meta.mtime_nsec(), meta.len());
        let is_one = match before.get(&id) {
            Some((last, is_one)) if *last == stamp => *is_one,
            _ => self.has_the_mark(path, id)?,
        };
        self.watched.called.insert(id, (stamp, is_one));
        if is_one {
            if self.watched.files.len() >= MAX_FILES {
                return Err(io::Error::other(format!("more than {MAX_FILES} secrets")));
            }
            self.watch(&held, id, false)?;
            let path = format!("{}/{path}", self.home);
            self.watched.files.insert(id, (Secret::Decoy, path));
        }
        Ok(true)
    }

    /// Reads the file at `path`, if it still is the one that was held.
    fn has_the_mark(&self, path: &str, id: FileId) -> io::Result<bool> {
        // A pipe that took its place is not waited for.
        let flags = OFlag::O_RDONLY | OFlag::O_NONBLOCK;
        let file = File::from(self.place.at(Path::new(path), flags)?);
        let meta = file.metadata()?;
        if !meta.is_file() || (meta.dev(), meta.ino()) != id {
            return Ok(false);
        }
        let mut content = Vec::new();
        file.take(MOST_BYTES).read_to_end(&mut content)?;
        Ok(is_decoy(&content))
    }
}
