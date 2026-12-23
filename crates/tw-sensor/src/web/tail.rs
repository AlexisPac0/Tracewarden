//! One log, followed from file to file as it is renamed.
//!
//! `logrotate` gives the log another name each night, and the web server a new file. The old one is
//! read to its end, and a while longer: the server still writes to it until its last visitor of before
//! is gone.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nix::fcntl::OFlag;

use super::places::Part;

/// Most bytes in a block, and most kept of a line. A web server takes requests of 8 KiB, and writes each
/// byte in up to four: the request and its status always fit.
const BLOCK: usize = 48 * 1024;

/// Most bytes read of what was written while the sensor was stopped. Rules look back an hour, and this is
/// far more than an hour for most sites.
const MAX_BEHIND: u64 = 64 * 1024 * 1024;

/// Most files followed for one log. More means a log renamed every few seconds.
const MAX_PARTS: usize = 4;

/// What tells a file from another, whatever its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileId {
    device: u64,
    inode: u64,
}

/// Whole lines, and where they end in their file.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Block {
    pub(super) lines: Vec<u8>,
    pub(super) file: FileId,
    pub(super) end: u64,
}

/// A log: the file that has its name now, last, and those that had it before.
#[derive(Debug)]
pub(super) struct Log {
    path: PathBuf,
    files: VecDeque<Followed>,
}

#[derive(Debug)]
struct Followed {
    file: File,
    id: FileId,
    /// How far it was read.
    read: u64,
    /// How far `tw-core` has it.
    settled: u64,
    /// Whether `read` is inside a line whose start was sent, or is not wanted.
    inside_a_line: bool,
    last_line: Instant,
}

impl Block {
    /// Whether there is probably more to read now: the block was cut where it was full.
    pub(super) fn is_full(&self) -> bool {
        self.lines.len() > BLOCK / 2
    }
}

impl Log {
    /// A log never read before: from its end, or whole.
    pub(super) fn open(path: PathBuf, from_the_end: bool) -> io::Result<Self> {
        let mut file = Followed::open(&path, 0)?;
        if from_the_end {
            file.go_to_the_end()?;
        }
        Ok(Self {
            path,
            files: [file].into(),
        })
    }

    /// A log that was read before, up to `parts`.
    pub(super) fn resume(path: PathBuf, parts: &[Part]) -> io::Result<Self> {
        let current = Followed::open(&path, 0)?;
        let mut files = VecDeque::new();
        for part in parts.iter().take(MAX_PARTS - 1) {
            let id = FileId {
                device: part.device,
                inode: part.inode,
            };
            if id == current.id {
                break;
            }
            match find_renamed(&path, id) {
                Some(mut file) => {
                    file.go_to(part.read)?;
                    files.push_back(file);
                }
                None => tracing::warn!(
                    path = %path.display(),
                    "this web log was renamed while tw-sensor was stopped, and its old file is gone \
                     or compressed: its last lines are not read"
                ),
            }
        }
        let mut current = current;
        let known = parts
            .iter()
            .find(|part| part.inode == current.id.inode && part.device == current.id.device);
        // One that is not known came after the others: read whole.
        current.go_to(known.map_or(0, |part| part.read))?;
        files.push_back(current);
        Ok(Self { path, files })
    }

    /// Takes in what happened to the name of the log, and to its size. Returns `false` once the log is
    /// gone for good: a file held open keeps its place on the disk.
    pub(super) fn follow_renames(&mut self, linger: Duration) -> bool {
        // Between two names there may be none: the next look finds the new file.
        let is_missing = match Followed::open(&self.path, 0) {
            Ok(now) => {
                if self.files.back().is_none_or(|last| last.id != now.id) {
                    self.files.push_back(now);
                }
                false
            }
            Err(error) => error.kind() == io::ErrorKind::NotFound,
        };
        let last = self.files.len().saturating_sub(1);
        let mut at = 0;
        self.files.retain_mut(|file| {
            file.notice_a_cut();
            let is_current = at == last && !is_missing;
            let is_over = file.settled == file.read && file.last_line.elapsed() >= linger;
            at += 1;
            is_current || !is_over
        });
        while self.files.len() > MAX_PARTS {
            self.files.pop_front();
        }
        !self.files.is_empty()
    }

    /// The next lines, oldest file first; `None` when there are none for now.
    pub(super) fn next_block(&mut self) -> Option<Block> {
        self.files.iter_mut().find_map(|file| {
            file.next_block().unwrap_or_else(|error| {
                tracing::warn!(path = %self.path.display(), %error, "cannot read this web log");
                None
            })
        })
    }

    /// Notes that `tw-core` has `file` up to `end`.
    pub(super) fn settle(&mut self, file: FileId, end: u64) {
        if let Some(file) = self.files.iter_mut().find(|followed| followed.id == file) {
            // Not past what was read: the file may have been cut since.
            file.settled = end.min(file.read);
        }
    }

    /// How far `tw-core` has each file.
    pub(super) fn places(&self) -> Vec<Part> {
        let part = |file: &Followed| Part {
            device: file.id.device,
            inode: file.id.inode,
            read: file.settled,
        };
        self.files.iter().map(part).collect()
    }
}

impl Followed {
    /// Opens `path`, if it is an ordinary file. A link is not followed: the user a web server runs as
    /// may own the folder, and could point it at a file of root.
    fn open(path: &Path, read: u64) -> io::Result<Self> {
        let flags = OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_NOCTTY;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(flags.bits())
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::other("it is not an ordinary file"));
        }
        Ok(Self {
            file,
            id: FileId {
                device: meta.dev(),
                inode: meta.ino(),
            },
            read,
            settled: read,
            inside_a_line: false,
            last_line: Instant::now(),
        })
    }

    fn go_to_the_end(&mut self) -> io::Result<()> {
        let size = self.file.metadata()?.len();
        let mut last = *b"\n";
        if let Some(before) = size.checked_sub(1) {
            self.file.read_at(&mut last, before)?;
        }
        self.jump(size, last != *b"\n");
        Ok(())
    }

    /// Goes on from `read`, where a line starts.
    fn go_to(&mut self, read: u64) -> io::Result<()> {
        let size = self.file.metadata()?.len();
        // Smaller than what was read of it: it was emptied, and filled again.
        let read = if read > size { 0 } else { read };
        let behind = size - read;
        if behind > MAX_BEHIND {
            tracing::warn!(
                behind,
                read = MAX_BEHIND,
                "too much was written to a web log while tw-sensor was stopped: only the end is read"
            );
            self.jump(size - MAX_BEHIND, true);
        } else {
            self.jump(read, false);
        }
        Ok(())
    }

    fn jump(&mut self, read: u64, inside_a_line: bool) {
        self.read = read;
        self.settled = read;
        self.inside_a_line = inside_a_line;
    }

    /// Starts again if the file is smaller than what was read: `logrotate` can copy it and empty it.
    fn notice_a_cut(&mut self) {
        if self
            .file
            .metadata()
            .is_ok_and(|meta| meta.len() < self.read)
        {
            self.jump(0, false);
        }
    }

    fn next_block(&mut self) -> io::Result<Option<Block>> {
        let mut bytes = vec![0; BLOCK];
        loop {
            let len = self.file.read_at(&mut bytes, self.read)?;
            let new = &bytes[..len];
            if self.inside_a_line {
                let end = new.iter().position(|byte| *byte == b'\n');
                self.read += end.map_or(len, |end| end + 1) as u64;
                self.inside_a_line = end.is_none();
                if len == 0 {
                    return Ok(None);
                }
                continue;
            }
            let end = match new.iter().rposition(|byte| *byte == b'\n') {
                Some(end) => end + 1,
                // A line longer than a block: its start says enough, and dropping it would let a
                // request hide behind its own length.
                None if len == BLOCK => {
                    self.inside_a_line = true;
                    len
                }
                // The server has not finished it.
                None => return Ok(None),
            };
            self.read += end as u64;
            self.last_line = Instant::now();
            bytes.truncate(end);
            return Ok(Some(Block {
                lines: bytes,
                file: self.id,
                end: self.read,
            }));
        }
    }
}

/// The file `id`, under another name that starts with the one of the log.
fn find_renamed(path: &Path, id: FileId) -> Option<Followed> {
    let name = path.file_name()?.to_str()?;
    let entries = fs::read_dir(path.parent()?).ok()?;
    entries
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(name))
        })
        .filter_map(|entry| Followed::open(&entry.path(), 0).ok())
        .find(|file| file.id == id)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    fn read(log: &Log) -> Vec<u64> {
        log.places().iter().map(|part| part.read).collect()
    }

    #[test]
    fn a_place_moves_when_tw_core_has_the_lines_not_when_they_are_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        fs::write(&path, "a".repeat(BLOCK - 1) + "\nsecond\n").unwrap();
        let mut log = Log::open(path.clone(), false).unwrap();
        let (first, second) = (log.next_block().unwrap(), log.next_block().unwrap());
        assert!(first.is_full() && !second.is_full());
        assert_eq!((log.next_block(), read(&log)), (None, vec![0]));
        log.settle(first.file, first.end);
        assert_eq!(read(&log), [BLOCK as u64]);

        // Renamed, and over for long, but `tw-core` does not have all of it.
        fs::rename(&path, dir.path().join("access.log.1")).unwrap();
        fs::write(&path, "").unwrap();
        assert!(log.follow_renames(Duration::ZERO));
        assert_eq!(read(&log), [BLOCK as u64, 0]);
        log.settle(second.file, second.end);
        assert!(log.follow_renames(Duration::ZERO));
        assert_eq!(read(&log), [0]);

        // The name goes, then the file.
        fs::remove_file(&path).unwrap();
        assert!(log.follow_renames(PATIENT));
        assert!(!log.follow_renames(Duration::ZERO));
    }

    const PATIENT: Duration = Duration::from_secs(3600);

    #[test]
    fn only_so_many_files_are_followed_for_one_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        fs::write(&path, "").unwrap();
        let mut log = Log::open(path.clone(), false).unwrap();
        for n in 0..10 {
            fs::rename(&path, dir.path().join(format!("access.log.{n}"))).unwrap();
            let mut file = File::create(&path).unwrap();
            writeln!(file, "{n}").unwrap();
            log.follow_renames(PATIENT);
        }
        assert_eq!(log.places().len(), MAX_PARTS);
        assert_eq!(log.next_block().unwrap().lines, b"6\n");
    }

    #[test]
    fn what_is_not_a_file_is_not_a_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRUSR).unwrap();
        for path in [&path, dir.path()] {
            assert!(Log::open(path.to_owned(), true).is_err());
        }
    }
}
