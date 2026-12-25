//! How far each log was read, and the file that remembers it.

use std::collections::BTreeMap;
use std::io;

use serde::{Deserialize, Serialize};

use crate::store::Store;

/// The name of the file.
const FILE: &str = "web";

/// Largest file read back: far more than the most logs take.
const MAX_BYTES: usize = 4 * 1024 * 1024;

/// How far each log was read, by its path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Places {
    format: Format,
    pub(super) logs: BTreeMap<String, Vec<Part>>,
}

impl Default for Places {
    fn default() -> Self {
        Self {
            format: Format::V1,
            logs: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Format {
    #[serde(rename = "tw.web/1")]
    V1,
}

/// A file that has or had the name of the log, and how much of it `tw-core` has.
///
/// Its disk is not kept: Btrfs, which Fedora uses, gives it another number each time the machine starts. The first versions wrote it, and what
/// they wrote is still read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Part {
    pub(super) inode: u64,
    pub(super) read: u64,
}

/// The places kept in `store`, if there are some. A file that holds anything else is reported and
/// ignored.
pub(super) fn load(store: &Store) -> Option<Places> {
    let read = store.read(FILE, MAX_BYTES).and_then(|bytes| {
        bytes
            .map(|bytes| serde_json::from_slice(&bytes).map_err(io::Error::other))
            .transpose()
    });
    read.unwrap_or_else(|error| {
        tracing::error!(
            path = %store.path(FILE).display(), %error,
            "this file is damaged: what was logged while tw-sensor was stopped is not read"
        );
        None
    })
}

/// Keeps `places` in `store`.
pub(super) fn save(store: &Store, places: &Places) -> io::Result<()> {
    let json = serde_json::to_vec(places).map_err(io::Error::other)?;
    store.replace(FILE, &json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_are_kept_and_a_damaged_file_is_ignored() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::open(&temp.path().join("state")).unwrap();
        assert_eq!(load(&store), None);
        let mut places = Places::default();
        let part = Part {
            inode: u64::MAX,
            read: 7,
        };
        places.logs.insert("/a \u{1}".to_owned(), vec![part, part]);
        save(&store, &places).unwrap();
        assert_eq!(load(&store), Some(places.clone()));
        // As the first versions wrote it.
        let old = r#"{"format":"tw.web/1","logs":{"/a":[{"device":41,"inode":7,"read":9}]}}"#;
        store.replace(FILE, old.as_bytes()).unwrap();
        places.logs = [("/a".to_owned(), vec![Part { inode: 7, read: 9 }])].into();
        assert_eq!(load(&store), Some(places));
        for bad in ["", "{}", r#"{"format":"tw.web/2","logs":{}}"#, "[1"] {
            store.replace(FILE, bad.as_bytes()).unwrap();
            assert_eq!(load(&store), None, "{bad}");
        }
    }
}
