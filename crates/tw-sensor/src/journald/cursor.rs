//! The cursor: where reading the journal got to, and the file that remembers it.

use std::fmt;
use std::io;

use serde::Deserialize;

use crate::store::Store;

/// The name of the file.
const FILE: &str = "cursor";

/// A place in the journal, as journald names it. Its content is journald's business; here it is
/// only checked to be one short printable word, since it becomes an argument of `journalctl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Cursor(String);

impl Cursor {
    /// Longest cursor accepted, in bytes; journald's are about 140.
    const MAX_LEN: usize = 512;

    pub(super) fn new(text: String) -> Option<Self> {
        let printable = text.bytes().all(|byte| byte.is_ascii_graphic());
        (!text.is_empty() && text.len() <= Self::MAX_LEN && printable).then_some(Self(text))
    }

    /// The cursor of a record, the only field of it read in this process: `tw-core` reads the
    /// rest. A typed struct, so whatever else the record holds is skipped, never built.
    pub(super) fn of_record(json: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        struct Record {
            #[serde(rename = "__CURSOR")]
            cursor: String,
        }
        let record: Record = serde_json::from_slice(json).ok()?;
        Self::new(record.cursor)
    }
}

impl fmt::Display for Cursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The cursor kept in `store`, if there is one. A file that holds anything else is reported and
/// ignored.
pub(super) fn load(store: &Store) -> Option<Cursor> {
    let cursor = match store.read(FILE, Cursor::MAX_LEN) {
        Ok(None) => return None,
        Ok(Some(bytes)) => String::from_utf8(bytes).ok().and_then(Cursor::new),
        Err(error) => {
            tracing::error!(path = %store.path(FILE).display(), %error, "cannot read this file");
            None
        }
    };
    if cursor.is_none() {
        tracing::error!(
            path = %store.path(FILE).display(),
            "this file is damaged: what was logged while tw-sensor was stopped is not read"
        );
    }
    cursor
}

/// Keeps `cursor` in `store`.
pub(super) fn save(store: &Store, cursor: &Cursor) -> io::Result<()> {
    store.replace(FILE, cursor.0.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_is_one_short_printable_word() {
        let real = "s=7257a698;i=17c;b=6c2a;m=845ddb91;t=6633f444a514a;x=38e3f60f7b47472f";
        assert_eq!(Cursor::new(real.to_owned()).unwrap().to_string(), real);
        assert!(Cursor::new("a".repeat(512)).is_some());
        for bad in ["", "a b", "a\n", "a\0", "é", &"a".repeat(513)] {
            assert_eq!(Cursor::new(bad.to_owned()), None, "{bad:?}");
        }
    }

    #[test]
    fn only_the_cursor_of_a_record_is_read() {
        let cursor = |json: &str| Cursor::of_record(json.as_bytes()).map(|c| c.to_string());
        assert_eq!(
            cursor(r#"{"MESSAGE":[1,{"a":2}],"__CURSOR":"s=1","_EXE":null}"#).as_deref(),
            Some("s=1")
        );
        let deep = format!(
            r#"{{"MESSAGE":{}{},"__CURSOR":"s=1"}}"#,
            "[".repeat(30_000),
            "]".repeat(30_000)
        );
        assert_eq!(cursor(&deep).as_deref(), Some("s=1"), "skipped, not built");
        for bad in [
            "",
            "{}",
            "[]",
            r#"{"__CURSOR":null}"#,
            r#"{"__CURSOR":["s=1"]}"#,
            r#"{"__CURSOR":"a b"}"#,
            r#"{"__CURSOR":"s=1""#,
        ] {
            assert_eq!(cursor(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_cursor_is_kept_and_a_damaged_file_is_ignored() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::open(&temp.path().join("state")).unwrap();
        assert_eq!(load(&store), None);
        let cursor = Cursor::new("s=1;i=2".to_owned()).unwrap();
        save(&store, &cursor).unwrap();
        assert_eq!(load(&store), Some(cursor));
        for bad in [&b""[..], b"a b", b"\xff", &[b'a'; 513], &[b'a'; 5000]] {
            store.replace(FILE, bad).unwrap();
            assert_eq!(load(&store), None);
        }
    }
}
