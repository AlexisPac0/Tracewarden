//! What each watched file was, kept between two runs.

use std::collections::{BTreeMap, BTreeSet};
use std::io;

use serde::{Deserialize, Serialize};
use tw_schema::{FileKind, FileState};

use super::list::{Scan, is_under};
use crate::store::Store;

/// The name of the file.
const FILE: &str = "files";

/// Its largest size: twice what the most files watched need.
const MAX_BYTES: usize = 64 * 1024 * 1024;

/// Changes when what follows does: another version is not read.
const FORMAT: &str = "tw.files/1";

/// What was found the last time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Known {
    format: String,
    /// The entries of the list of watched files that were looked at. A file found by another one is
    /// new to the list, not to the machine.
    pub(super) lists: BTreeSet<String>,
    /// The file system each home was on. When a file of a home is missing and the home is on
    /// another one, the home is not mounted.
    pub(super) homes: BTreeMap<String, u64>,
    /// What was never looked at because it could not be: a home that is mounted later, a folder that
    /// could not be read. What is found there the first time may have been there for years.
    pub(super) unseen: BTreeSet<String>,
    pub(super) files: BTreeMap<String, Seen>,
}

impl Default for Known {
    fn default() -> Self {
        Self {
            format: FORMAT.to_owned(),
            lists: BTreeSet::new(),
            homes: BTreeMap::new(),
            unseen: BTreeSet::new(),
            files: BTreeMap::new(),
        }
    }
}

impl Known {
    /// Notes what `scan` looked at; returns whether anything is new.
    pub(super) fn update(&mut self, scan: &Scan) -> bool {
        let before = (self.lists.clone(), self.homes.clone(), self.unseen.clone());
        self.lists
            .extend(scan.lists.iter().map(|&list| list.to_owned()));
        self.homes.extend(scan.homes.clone());
        let hidden = scan.hidden.iter().map(|(path, _)| path);
        self.unseen = hidden
            .filter(|hidden| !self.files.keys().any(|path| is_under(path, hidden)))
            .cloned()
            .collect();
        before != (self.lists.clone(), self.homes.clone(), self.unseen.clone())
    }

    /// Whether nothing was known of `path`, which `list` leads to, not even that it was absent.
    pub(super) fn is_new_to(&self, path: &str, list: &str) -> bool {
        !self.lists.contains(list) || self.unseen.iter().any(|unseen| is_under(path, unseen))
    }
}

/// A file as it was seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Seen {
    /// What is told.
    pub(super) state: FileState,
    /// What tells, without reading it, whether it may have changed.
    pub(super) stamp: Stamp,
}

impl Seen {
    /// The one `before`, if nothing but its times moved. For one that is still being replaced after a while: whoever does it is slow, and has just taken its name away
    /// from the old one. The next look sees the new one.
    pub(super) fn or_the_old_one(self, before: Option<&Self>) -> Self {
        let is_the_old_one =
            |before: &&Self| before.stamp.inode == self.stamp.inode && before.state == self.state;
        before.filter(is_the_old_one).copied().unwrap_or(self)
    }

    /// Whether the file has a content of its own, which can be written again.
    pub(super) fn is_content(&self) -> bool {
        matches!(self.state.kind, FileKind::File | FileKind::Link)
    }
}

/// What moves when a file is touched. The last field cannot be set by a program: it takes moving the
/// clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Stamp {
    pub(super) inode: u64,
    pub(super) size: u64,
    pub(super) mode: u32,
    pub(super) uid: u32,
    pub(super) gid: u32,
    /// When it was written: seconds, then nanoseconds.
    pub(super) modified: (i64, i64),
    /// When it, its owner or its mode changed.
    pub(super) changed: (i64, i64),
}

/// What is kept in `store`; `None` on the first run. A damaged file is reported, and the run is then
/// like the first one.
pub(super) fn load(store: &Store) -> Option<Known> {
    let read = store.read(FILE, MAX_BYTES).and_then(|bytes| {
        let known = bytes.map(|bytes| serde_json::from_slice::<Known>(&bytes));
        known.transpose().map_err(io::Error::other)
    });
    match read {
        Ok(Some(known)) if known.format == FORMAT => Some(known),
        Ok(None) => None,
        Ok(Some(_)) => {
            tracing::error!(
                path = %store.path(FILE).display(),
                "this file is of another version: files changed while tw-sensor was stopped are not told"
            );
            None
        }
        Err(error) => {
            tracing::error!(
                path = %store.path(FILE).display(),
                %error,
                "this file is damaged: files changed while tw-sensor was stopped are not told"
            );
            None
        }
    }
}

/// Keeps `known` in `store`.
pub(super) fn save(store: &Store, known: &Known) -> io::Result<()> {
    let bytes = serde_json::to_vec(known).map_err(io::Error::other)?;
    store.replace(FILE, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tw_schema::FileMode;

    #[test]
    fn what_is_known_comes_back_and_anything_else_is_ignored() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::open(&temp.path().join("state")).unwrap();
        assert_eq!(load(&store), None);
        let seen = Seen {
            state: FileState {
                kind: FileKind::File,
                sha256: None,
                size: 1,
                mode: FileMode::new(0o644),
                uid: 0,
                gid: 0,
            },
            stamp: Stamp {
                inode: u64::MAX,
                size: 1,
                mode: 0o100_644,
                uid: 0,
                gid: 0,
                modified: (-1, 999_999_999),
                changed: (i64::MAX, 0),
            },
        };
        let mut known = Known::default();
        known.files.insert("/etc/passwd".to_owned(), seen);
        known.lists.insert("/etc/passwd".to_owned());
        known.homes.insert("/home/a".to_owned(), 42);
        known.unseen.insert("/home/b".to_owned());
        save(&store, &known).unwrap();
        assert_eq!(load(&store), Some(known.clone()));

        known.format = "tw.files/2".to_owned();
        save(&store, &known).unwrap();
        assert_eq!(load(&store), None);
        store.replace(FILE, b"{\"format\":\"tw.files/1\"").unwrap();
        assert_eq!(load(&store), None);
    }
}
