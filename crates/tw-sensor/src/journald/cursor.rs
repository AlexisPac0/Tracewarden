//! The cursor: where reading the journal got to, and the file that remembers it.

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// The name of the file.
const FILE: &str = "cursor";

/// The name of the file while it is written.
const NEW_FILE: &str = "cursor.new";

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

/// Why the state directory cannot be used.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// A system call failed.
    #[error("cannot {action} {}: {source}", path.display())]
    Io {
        /// What was attempted.
        action: &'static str,
        /// On which path.
        path: PathBuf,
        /// The error.
        source: io::Error,
    },
    /// Someone else could change what is in the directory, or swap it for another.
    #[error("{} is not safe to keep state in: {reason}", path.display())]
    Unsafe {
        /// The directory at fault: the state directory or one above it.
        path: PathBuf,
        /// What is wrong with it.
        reason: &'static str,
    },
}

/// The directory that remembers the cursor, checked once when it is opened.
#[derive(Debug)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    /// Opens `dir`, creating it with mode 0700 if it is missing.
    ///
    /// The sensor runs as root and writes there, so nobody else may be able to change the
    /// directory, or to swap one above it for a link to somewhere else.
    ///
    /// # Errors
    ///
    /// Fails if the directory cannot be created, or is not safe.
    pub fn open(dir: &Path) -> Result<Self, StoreError> {
        let error = |action, path: &Path| {
            let path = path.to_path_buf();
            move |source| StoreError::Io {
                action,
                path,
                source,
            }
        };
        let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
            return Err(StoreError::Unsafe {
                path: dir.to_path_buf(),
                reason: "it is not a directory of its own",
            });
        };
        // Links above are followed once, here: the path used from now on has none.
        let parent = parent
            .canonicalize()
            .map_err(error("find the directory", parent))?;
        for above in parent.ancestors() {
            check(above, Place::Above)?;
        }
        let dir = parent.join(name);
        match DirBuilder::new().mode(0o700).create(&dir) {
            // The umask may have removed bits.
            Ok(()) => fs::set_permissions(&dir, Permissions::from_mode(0o700))
                .map_err(error("set the mode of", &dir))?,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => check(&dir, Place::State)?,
            Err(e) => return Err(error("create", &dir)(e)),
        }
        Ok(Self { dir })
    }

    /// The cursor kept, if there is one. A file that holds anything else is reported and ignored.
    pub(super) fn load(&self) -> Option<Cursor> {
        let path = self.dir.join(FILE);
        let mut text = String::new();
        let read = File::open(&path).and_then(|file| {
            // One byte past the limit, to tell a longer file.
            file.take(Cursor::MAX_LEN as u64 + 1)
                .read_to_string(&mut text)
        });
        match read {
            Ok(_) => {
                let cursor = Cursor::new(text);
                if cursor.is_none() {
                    tracing::error!(
                        path = %path.display(),
                        "this file is damaged: what was logged while tw-sensor was stopped is not \
                         read"
                    );
                }
                cursor
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => {
                tracing::error!(
                    path = %path.display(),
                    %error,
                    "cannot read this file: what was logged while tw-sensor was stopped is not read"
                );
                None
            }
        }
    }

    /// Replaces the cursor kept. The file always holds the old one or the new one, whole.
    pub(super) fn save(&self, cursor: &Cursor) -> io::Result<()> {
        let new = self.dir.join(NEW_FILE);
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&new)?;
        file.write_all(cursor.0.as_bytes())?;
        // On disk before it gets its name: a power cut must not leave an empty file.
        file.sync_all()?;
        fs::rename(&new, self.dir.join(FILE))
    }
}

/// Which directory [`check`] looks at.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// The state directory: this user's, and nobody else enters it.
    State,
    /// One above it: root's or this user's, and nobody else can rename what is in it.
    Above,
}

fn check(dir: &Path, place: Place) -> Result<(), StoreError> {
    let meta = fs::symlink_metadata(dir).map_err(|source| StoreError::Io {
        action: "inspect",
        path: dir.to_path_buf(),
        source,
    })?;
    match fault(
        meta.is_dir(),
        meta.uid(),
        meta.mode(),
        nix::unistd::geteuid().as_raw(),
        place,
    ) {
        None => Ok(()),
        Some(reason) => Err(StoreError::Unsafe {
            path: dir.to_path_buf(),
            reason,
        }),
    }
}

/// What is wrong with a directory of owner `owner` and mode `mode`, for a process of user `me`.
fn fault(is_dir: bool, owner: u32, mode: u32, me: u32, place: Place) -> Option<&'static str> {
    /// In a sticky directory, only the owner of a file renames it.
    const STICKY: u32 = 0o1000;
    if !is_dir {
        return Some("it is not a directory");
    }
    if owner != me && (place == Place::State || owner != 0) {
        return Some("it belongs to another user");
    }
    let open = match place {
        Place::State => mode & 0o077 != 0,
        Place::Above => mode & 0o022 != 0 && mode & STICKY == 0,
    };
    open.then_some("other users can change it")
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
    fn the_cursor_is_replaced_whole_and_private() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("state");
        let store = Store::open(&dir).unwrap();
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0o700);
        assert_eq!(store.load(), None);
        for name in ["a-rather-long-cursor", "short"] {
            let cursor = Cursor::new(name.to_owned()).unwrap();
            store.save(&cursor).unwrap();
            assert_eq!(Store::open(&dir).unwrap().load(), Some(cursor));
        }
        assert_eq!(fs::read(dir.join(FILE)).unwrap(), b"short");
        assert_eq!(fs::metadata(dir.join(FILE)).unwrap().mode() & 0o7777, 0o600);
        assert!(!dir.join(NEW_FILE).exists());
        // Left by a crash in the middle of a write: overwritten by the next one.
        fs::write(dir.join(NEW_FILE), "half of a longer cur").unwrap();
        let cursor = Cursor::new("after".to_owned()).unwrap();
        store.save(&cursor).unwrap();
        assert_eq!(store.load(), Some(cursor));
    }

    #[test]
    fn a_damaged_file_is_ignored() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::open(&temp.path().join("state")).unwrap();
        for bad in [&b""[..], b"a b", b"\xff", &[b'a'; 513], &[b'a'; 5000]] {
            fs::write(store.dir.join(FILE), bad).unwrap();
            assert_eq!(store.load(), None);
        }
    }

    #[test]
    fn a_directory_others_can_change_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let open = |path: &Path| Store::open(path);
        let dir = temp.path().join("state");
        open(&dir).unwrap();
        for mode in [0o750, 0o701, 0o770] {
            fs::set_permissions(&dir, Permissions::from_mode(mode)).unwrap();
            assert!(
                matches!(open(&dir), Err(StoreError::Unsafe { path, .. }) if path.ends_with("state")),
                "{mode:o}"
            );
        }
        // A link, even to a good directory.
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(temp.path(), &link).unwrap();
        assert!(matches!(open(&link), Err(StoreError::Unsafe { .. })));
        // One above it: others could rename the state directory.
        let above = temp.path().join("above");
        fs::create_dir(&above).unwrap();
        fs::set_permissions(&above, Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            open(&above.join("state")),
            Err(StoreError::Unsafe { path, .. }) if path.ends_with("above")
        ));
        assert!(
            !above.join("state").exists(),
            "checked before it is created"
        );
        // Higher up: others could rename the directory that holds it.
        let middle = above.join("middle");
        DirBuilder::new().mode(0o700).create(&middle).unwrap();
        assert!(matches!(
            open(&middle.join("state")),
            Err(StoreError::Unsafe { path, .. }) if path.ends_with("above")
        ));
        // Missing, or no directory of its own.
        assert!(matches!(
            open(&temp.path().join("no/state")),
            Err(StoreError::Io { .. })
        ));
        assert!(matches!(
            open(Path::new("/")),
            Err(StoreError::Unsafe { .. })
        ));
    }

    #[test]
    fn who_owns_a_directory_decides_who_can_change_it() {
        use Place::{Above, State};
        let ok = |owner, mode, me, place| fault(true, owner, mode, me, place).is_none();
        // tw-sensor runs as root: a directory of tw-core's user is not safe, wherever it is.
        assert!(!ok(990, 0o700, 0, State));
        assert!(!ok(990, 0o700, 0, Above));
        assert!(ok(0, 0o700, 0, State) && ok(0, 0o755, 0, Above));
        // Run by a user, for development: root's directories are fine above, not to write in.
        assert!(ok(1000, 0o700, 1000, State) && ok(0, 0o755, 1000, Above));
        assert!(!ok(0, 0o700, 1000, State));
        // /tmp: open to all, but sticky.
        assert!(ok(0, 0o1777, 0, Above) && !ok(0, 0o777, 0, Above) && !ok(0, 0o775, 0, Above));
        assert!(!ok(0, 0o1777, 0, State));
        assert!(fault(false, 0, 0o700, 0, State).is_some());
    }
}
