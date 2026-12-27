//! What is in a file, in one number: its SHA-256. And whether anyone but an administrator can change it (ADR 0049).

use std::collections::HashMap;
#[cfg(unix)]
use std::fs::OpenOptions;
use std::fs::{File, Metadata};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::Duration;
use std::time::SystemTime;

use sha2::{Digest as _, Sha256 as Hasher};
use tw_schema::alert::Sha256;

/// Largest file that is sealed. Programs with all that they need inside are of a few hundred megabytes.
const MOST: u64 = 1 << 30;

/// Most seals remembered.
const MOST_KNOWN: usize = 256;

/// A file that is smaller is read each time: that takes a few milliseconds, and no doubt is left.
#[cfg(unix)]
const WORTH_KNOWING: u64 = 1 << 20;

/// How long ago a file last changed, at least, for its seal to be kept: two changes in the same instant have the same time.
#[cfg(unix)]
const SETTLED: Duration = Duration::from_secs(2);

/// The seal of the file at `path`.
///
/// # Errors
///
/// Fails if it cannot be read, is not an ordinary file, or is larger than a gigabyte. On Windows, also if it is a link.
pub fn of(path: &Path) -> io::Result<Sha256> {
    let (file, meta) = open(path)?;
    read(file, &meta)
}

/// Opens a file that someone else may have put there. It may be a pipe that waits, or a device that does something once it is opened: it is held first, which
/// opens nothing, and opened once it is known to be a file.
#[cfg(unix)]
fn open(path: &Path) -> io::Result<(File, Metadata)> {
    use nix::fcntl::OFlag;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let held = OpenOptions::new()
        .read(true)
        .custom_flags(OFlag::O_PATH.bits())
        .open(path)?;
    let meta = is_worth_reading(held.metadata()?)?;
    let file = File::open(format!("/proc/self/fd/{}", held.as_raw_fd()))?;
    Ok((file, meta))
}

/// Opens a file that someone else may have put there: not a link, whose other end could be anything.
#[cfg(windows)]
fn open(path: &Path) -> io::Result<(File, Metadata)> {
    if std::fs::symlink_metadata(path)?.is_symlink() {
        return Err(io::Error::other("it is a link"));
    }
    let file = File::open(path)?;
    let meta = is_worth_reading(file.metadata()?)?;
    Ok((file, meta))
}

/// Gives back what is known of a file, if it can be sealed.
fn is_worth_reading(meta: Metadata) -> io::Result<Metadata> {
    if !meta.is_file() {
        return Err(io::Error::other("it is not an ordinary file"));
    }
    if meta.len() > MOST {
        return Err(io::Error::other("it is too large"));
    }
    Ok(meta)
}

fn read(file: File, meta: &Metadata) -> io::Result<Sha256> {
    let mut hasher = Hasher::new();
    let mut buffer = vec![0; 128 * 1024];
    // It can grow while it is read.
    let mut file = file.take(meta.len().saturating_add(1));
    loop {
        let read = match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        hasher.update(&buffer[..read]);
    }
    Ok(Sha256::from_bytes(hasher.finalize().into()))
}

/// Seals of large files that were taken already.
#[derive(Debug, Default)]
pub struct Seals {
    known: HashMap<PathBuf, (Version, Sha256)>,
}

/// A large file as it is now. On Linux, the kernel notes when it changed, and nobody can set that time. On Windows whoever owns the file can set all of its times:
/// there, a seal is never kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Version {
    file: (u64, u64),
    size: u64,
    changed: (i64, i64),
    /// For a file whose number was given to another one.
    made: Option<SystemTime>,
}

impl Version {
    #[cfg(unix)]
    fn of(meta: &Metadata) -> Option<Self> {
        use std::os::unix::fs::MetadataExt as _;
        let changed = Duration::from_secs(meta.ctime().try_into().ok()?);
        let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH + changed);
        let is_settled = since.is_ok_and(|since| since >= SETTLED);
        (is_settled && meta.len() >= WORTH_KNOWING).then(|| Self {
            file: (meta.dev(), meta.ino()),
            size: meta.len(),
            changed: (meta.ctime(), meta.ctime_nsec()),
            made: meta.created().ok(),
        })
    }

    #[cfg(windows)]
    fn of(_: &Metadata) -> Option<Self> {
        None
    }
}

impl Seals {
    /// As [`of`], without reading again a file that did not change.
    ///
    /// # Errors
    ///
    /// Those of [`of`].
    pub fn of(&mut self, path: &Path) -> io::Result<Sha256> {
        let (file, meta) = open(path)?;
        let version = Version::of(&meta);
        if let (Some(version), Some((known, seal))) = (version, self.known.get(path)) {
            if *known == version {
                return Ok(*seal);
            }
        }
        let seal = read(file, &meta)?;
        if let Some(version) = version {
            if self.known.len() >= MOST_KNOWN {
                self.known.clear();
            }
            self.known.insert(path.to_owned(), (version, seal));
        }
        Ok(seal)
    }
}

/// Whether only an administrator can change the file at `path`, or put another one in its place. `path` has no link in it: see [`Path::canonicalize`].
#[cfg(unix)]
#[must_use]
pub fn is_of_administrators(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    path.is_absolute()
        && path.ancestors().all(|part| {
            std::fs::symlink_metadata(part)
                .is_ok_and(|meta| meta.uid() == 0 && meta.mode() & 0o022 == 0 && !meta.is_symlink())
        })
}

/// Whether only an administrator can change the file at `path`, or put another one in its place: it is where Windows and its programs are, and the access list of
/// its folder says so too.
#[cfg(windows)]
#[must_use]
pub fn is_of_administrators(path: &Path) -> bool {
    let text = path.to_string_lossy().to_ascii_lowercase();
    let is_there = [
        r"c:\program files\",
        r"c:\program files (x86)\",
        r"c:\windows\",
    ]
    .into_iter()
    .any(|folder| text.starts_with(folder));
    is_there && matches!(crate::access::stranger_who_changes(path), Ok(None))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn a_seal_follows_what_is_in_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.py");
        fs::write(&path, "abc").unwrap();
        // The one that everybody knows.
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(of(&path).unwrap().to_string(), abc);
        let mut seals = Seals::default();
        assert_eq!(seals.of(&path).unwrap().to_string(), abc);
        // The same size, and the same date.
        let date = fs::metadata(&path).unwrap().modified().unwrap();
        fs::write(&path, "abd").unwrap();
        let file = File::options().write(true).open(&path).unwrap();
        file.set_modified(date).unwrap();
        assert_ne!(seals.of(&path).unwrap().to_string(), abc);
        // Another file in its place.
        fs::write(dir.path().join("other"), "abc").unwrap();
        fs::rename(dir.path().join("other"), &path).unwrap();
        assert_eq!(seals.of(&path).unwrap().to_string(), abc);
        fs::remove_file(&path).unwrap();
        assert!(seals.of(&path).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_large_file_is_not_read_again_until_it_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.AppImage");
        fs::write(&path, vec![1; usize::try_from(WORTH_KNOWING).unwrap()]).unwrap();
        let mut seals = Seals::default();
        let first = seals.of(&path).unwrap();
        // It just changed: it may change again in the same instant.
        assert!(seals.known.is_empty());
        std::thread::sleep(SETTLED + Duration::from_secs(1));
        assert_eq!(seals.of(&path).unwrap(), first);
        assert_eq!(seals.known.len(), 1);
        assert_eq!(seals.of(&path).unwrap(), first);
        fs::write(&path, vec![2; usize::try_from(WORTH_KNOWING).unwrap()]).unwrap();
        assert_ne!(seals.of(&path).unwrap(), first);
    }

    #[test]
    fn only_ordinary_files_have_a_seal() {
        let dir = tempfile::tempdir().unwrap();
        assert!(of(dir.path()).is_err());
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink("/dev/zero", &link).unwrap();
            assert!(of(&link).is_err());
            assert!(of(Path::new("/dev/zero")).is_err());
            let pipe = dir.path().join("pipe");
            nix::unistd::mkfifo(&pipe, nix::sys::stat::Mode::S_IRWXU).unwrap();
            assert!(of(&pipe).is_err());
        }
    }

    #[test]
    fn a_program_of_the_system_is_told_from_one_of_a_user() {
        let system = if cfg!(windows) {
            r"C:\Windows\System32\cmd.exe"
        } else {
            "/usr/bin/env"
        };
        let system = Path::new(system).canonicalize().unwrap();
        // Windows writes it `\\?\C:\…`.
        let text = system.to_string_lossy().replace(r"\\?\", "");
        assert!(is_of_administrators(Path::new(&text)));
        let dir = tempfile::tempdir().unwrap();
        let mine = dir.path().join("x");
        fs::write(&mine, "").unwrap();
        assert!(!is_of_administrators(&mine));
        assert!(!is_of_administrators(Path::new("x")));
    }
}
