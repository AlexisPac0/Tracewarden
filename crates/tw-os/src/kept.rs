//! The small files that only an administrator writes, and that `tw-core` and `tw-sensor` read again when they change: what the owner said is normal (ADR 0049), and what is
//! stopped for real (ADR 0066).

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// How often the file is looked at, by whoever follows it.
const EVERY: Duration = Duration::from_secs(1);

/// What such a file holds. By default, nothing: what there is without a file.
pub trait Kept: Clone + Default + PartialEq {
    /// Largest file.
    const MAX_BYTES: usize;

    /// What `bytes` say.
    ///
    /// # Errors
    ///
    /// Says why they are not in its format.
    fn from_json(bytes: &[u8]) -> Result<Self, String>;

    /// The file, ending with a newline.
    fn to_json(&self) -> String;
}

/// What `path` holds: nothing if there is no such file.
///
/// # Errors
///
/// Fails if it cannot be read, is not in its format, or, on Linux, if others than root can write it. On Windows, the access list of its folder keeps it.
pub fn load<T: Kept>(path: &Path) -> io::Result<T> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(T::default()),
        Err(error) => return Err(error),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let meta = file.metadata()?;
        // Our own file is no stranger's either: that of a test.
        let is_ours = meta.uid() == 0 || meta.uid() == crate::user_id();
        if !is_ours || meta.mode() & 0o022 != 0 {
            return Err(io::Error::other("others than root can write it"));
        }
    }
    let mut bytes = Vec::new();
    // One byte past the limit, to tell a longer file.
    file.take(T::MAX_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    T::from_json(&bytes).map_err(io::Error::other)
}

/// Writes `kept` at `path`, which always holds the old content or the new one, whole.
///
/// # Errors
///
/// Fails if the folder cannot be written.
pub fn save(path: &Path, kept: &impl Kept) -> io::Result<()> {
    let new = path.with_extension("new");
    // One that a run left when it was stopped.
    match fs::remove_file(&new) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    // `tw-core` and the desktop read it. On Windows, it has the access list of its folder.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o644);
    let mut file = options.open(&new)?;
    #[cfg(unix)]
    file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
    file.write_all(kept.to_json().as_bytes())?;
    // On disk before it gets its name: a power cut must not leave an empty file.
    file.sync_all()?;
    fs::rename(&new, path)
}

/// The file as it was when it was last read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Version {
    size: u64,
    written: Option<SystemTime>,
    /// It is replaced as a whole: another one has another number. And its rights: whether others can write it.
    #[cfg(unix)]
    number: (u64, u32),
}

impl Version {
    fn of(meta: &Metadata) -> Self {
        Self {
            size: meta.len(),
            written: meta.modified().ok(),
            #[cfg(unix)]
            number: {
                use std::os::unix::fs::MetadataExt as _;
                (meta.ino(), meta.mode())
            },
        }
    }
}

/// Such a file, read again when it changes: nobody has to restart anything.
#[derive(Debug)]
pub struct Followed<T> {
    path: PathBuf,
    kept: T,
    version: Option<Version>,
    /// Why there is nothing, if the file cannot be used.
    trouble: Option<String>,
    looked: Option<Instant>,
}

impl<T: Kept> Followed<T> {
    /// The one at `path`, which is read at the first [`Followed::look`].
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            kept: T::default(),
            version: None,
            trouble: None,
            looked: None,
        }
    }

    /// Reads the file again if it changed, at most once a second; returns whether it did. A file that cannot be used holds nothing.
    pub fn look(&mut self, now: Instant) -> bool {
        if self
            .looked
            .is_some_and(|last| now.duration_since(last) < EVERY)
        {
            return false;
        }
        let is_first = self.looked.replace(now).is_none();
        let version = fs::metadata(&self.path).ok().map(|meta| Version::of(&meta));
        if version == self.version && !is_first {
            return false;
        }
        self.version = version;
        let (kept, trouble) = match load(&self.path) {
            Ok(kept) => (kept, None),
            Err(error) => (T::default(), Some(error.to_string())),
        };
        let is_other = kept != self.kept || trouble != self.trouble;
        self.kept = kept;
        self.trouble = trouble;
        is_other
    }

    /// What was read last.
    #[must_use]
    pub fn kept(&self) -> &T {
        &self.kept
    }

    /// Why it holds nothing although there is a file.
    #[must_use]
    pub fn trouble(&self) -> Option<&str> {
        self.trouble.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use tw_schema::approval::{Approval, Approvals, Approved, Right};
    use tw_schema::{EventId, FilePath, Timestamp};

    use super::*;

    fn one(path: &str) -> Approvals {
        Approvals(vec![Approval {
            id: EventId::generate(),
            right: Right::Input,
            program: Approved {
                path: FilePath::new(path).unwrap(),
                sha256: None,
            },
            script: None,
            tool: None,
            at: Timestamp::now(),
        }])
    }

    #[test]
    fn what_is_written_is_followed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("approvals.json");
        let mut followed = Followed::<Approvals>::new(path.clone());
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        // No file is no trouble.
        assert!(!followed.look(at(0)));
        assert_eq!(followed.trouble(), None);
        let (first, second) = (one("/usr/bin/a"), one("/usr/bin/b"));
        save(&path, &first).unwrap();
        // Not twice in a second.
        assert!(!followed.look(at(0)));
        assert!(followed.look(at(1)));
        assert_eq!(*followed.kept(), first);
        assert!(!followed.look(at(2)));
        // As long as the other one, and written in the same instant.
        save(&path, &second).unwrap();
        assert!(followed.look(at(3)));
        assert_eq!(*followed.kept(), second);
        fs::write(&path, "{").unwrap();
        assert!(followed.look(at(4)));
        assert!(followed.kept().0.is_empty());
        assert!(followed.trouble().is_some());
        fs::remove_file(&path).unwrap();
        assert!(followed.look(at(5)));
        assert_eq!(followed.trouble(), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_others_can_write_approves_nothing() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("approvals.json");
        save(&path, &one("/usr/bin/a")).unwrap();
        assert_eq!(load::<Approvals>(&path).unwrap().0.len(), 1);
        for mode in [0o664, 0o646] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(load::<Approvals>(&path).is_err(), "{mode:o}");
        }
        // Told as soon as it is so, though nothing in it changed.
        save(&path, &one("/usr/bin/a")).unwrap();
        let mut followed = Followed::<Approvals>::new(path.clone());
        let start = Instant::now();
        assert!(followed.look(start) && followed.trouble().is_none());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(followed.look(start + EVERY) && followed.trouble().is_some());
    }
}
