//! A file that says something as long as the program that wrote it lives, whatever ends that program.
//!
//! On Linux it is locked, and the kernel lets go of the lock when the process ends. On Windows the system removes the file itself.

use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::Path;

/// The file, as its writer holds it. Everyone may read it.
#[derive(Debug)]
pub struct Held {
    #[cfg(unix)]
    _file: nix::fcntl::Flock<File>,
    #[cfg(windows)]
    _file: File,
}

impl Held {
    /// Writes a new file at `path`, and holds it.
    ///
    /// # Errors
    ///
    /// Fails if there is one already, or if it cannot be written.
    pub fn create(path: &Path, text: &[u8]) -> io::Result<Self> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o644);
        // FILE_FLAG_DELETE_ON_CLOSE.
        #[cfg(windows)]
        std::os::windows::fs::OpenOptionsExt::custom_flags(&mut options, 0x0400_0000);
        let mut file = options.open(path)?;
        file.write_all(text)?;
        #[cfg(unix)]
        let file = nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock)
            .map_err(|(_, error)| io::Error::from(error))?;
        Ok(Self { _file: file })
    }
}

/// The first `most` bytes of the file at `path`; `None` if there is none, or if nobody holds it any more.
#[must_use]
pub fn read(path: &Path, most: u64) -> Option<Vec<u8>> {
    let file = File::open(path).ok()?;
    #[cfg(unix)]
    let file = match nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockSharedNonblock) {
        // Nobody holds it: a crash left the file behind.
        Ok(_) => return None,
        Err((file, _)) => file,
    };
    let mut bytes = Vec::new();
    file.take(most).read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::{Held, read};

    #[test]
    fn it_is_read_while_it_is_held_and_not_after() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reason");
        assert_eq!(read(&path, 100), None);
        let held = Held::create(&path, b"why").unwrap();
        assert!(Held::create(&path, b"other").is_err(), "never replaced");
        assert_eq!(read(&path, 100).as_deref(), Some(&b"why"[..]));
        assert_eq!(read(&path, 2).as_deref(), Some(&b"wh"[..]));
        drop(held);
        assert_eq!(read(&path, 100), None);
    }
}
