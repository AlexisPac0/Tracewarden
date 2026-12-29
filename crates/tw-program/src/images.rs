//! AppImages: programs in one file (ADR 0022).
//!
//! When it starts, an AppImage shows what it holds in a new folder, `/tmp/.mount_…`, for as long as it runs, and starts the program that is in it. So the path
//! of that program says nothing, and is another one each time. The file that was started says it all: here it is found.
//!
//! What it shows goes through FUSE: a process of the AppImage itself answers for each file. The kernel numbers this line, and gives its number on both sides: as
//! the disk that the program is on, and in what it says of the file that this process has open.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;

use crate::{Running, find};

/// Where an AppImage shows what it holds.
const START: &str = "/tmp/.mount_";

/// The device that a process answers through.
const FUSE: &str = "/dev/fuse";

/// Most lines remembered.
const MOST: usize = 64;

/// Whether `path` is in what an AppImage shows.
#[must_use]
pub fn is_inside(path: &str) -> bool {
    path.starts_with(START)
}

/// The process that answers for an AppImage, and the file that it is.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Server {
    pid: u32,
    path: String,
}

/// Those found before.
#[derive(Debug, Default)]
pub struct Images {
    known: HashMap<u32, Server>,
}

impl Images {
    /// The file of the AppImage that `running` comes from; `None` if it is in none, or if nobody can tell which one. `root` and `homes` are those of
    /// [`crate::Programs::path`].
    pub(crate) fn of(
        &mut self,
        running: &Running,
        root: &Path,
        homes: &[String],
    ) -> Option<String> {
        let says = running.inside_image()?;
        // Its path can be a lie, but not the disk that the kernel took it from.
        let maps = File::open(format!("/proc/{}/maps", running.pid)).ok()?;
        let line = line_of(BufReader::with_capacity(4096, maps), says)?;
        if let Some(server) = self.known.get(&line) {
            if answers(server.pid, line) != Answers::No {
                return Some(server.path.clone());
            }
        }
        let server = server_of(line, running.user, root, homes)?;
        if self.known.len() >= MOST {
            self.known.clear();
        }
        let path = server.path.clone();
        self.known.insert(line, server);
        Some(path)
    }
}

/// The number of the line of FUSE that the program at `path` comes through, from the `maps` of a process that runs it, which say the disk of each file, as
/// `00:62`; `None` if it is on a real disk. They are read no further than needed: an editor has thousands, which take the kernel milliseconds to write.
fn line_of(maps: impl BufRead, path: &str) -> Option<u32> {
    let disk = maps.lines().map_while(Result::ok).find_map(|map| {
        // The addresses, the rights, the place in the file, the disk and the inode.
        let mut parts = map.strip_suffix(path)?.split_ascii_whitespace();
        let disk = parts.nth(3)?;
        (parts.count() == 1).then(|| disk.to_owned())
    })?;
    let (kind, line) = disk.split_once(':')?;
    let is_real = u32::from_str_radix(kind, 16).ok()? != 0;
    let line = u32::from_str_radix(line, 16).ok()?;
    (!is_real).then_some(line)
}

/// Whether a process answers through a line of FUSE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answers {
    Yes,
    /// It answers through one, and the kernel does not say which: it does since 2025.
    Perhaps,
    No,
}

/// Whether the process `pid` answers through `line`.
fn answers(pid: u32, line: u32) -> Answers {
    let mut found = Answers::No;
    for file in fs::read_dir(format!("/proc/{pid}/fd"))
        .into_iter()
        .flatten()
        .flatten()
    {
        if fs::read_link(file.path()).is_ok_and(|path| path == Path::new(FUSE)) {
            let number = file.file_name();
            let says = fs::read_to_string(
                Path::new("/proc")
                    .join(pid.to_string())
                    .join("fdinfo")
                    .join(number),
            );
            match said(&says.unwrap_or_default()) {
                Some(said) if said == line => return Answers::Yes,
                Some(_) => {}
                None => found = Answers::Perhaps,
            }
        }
    }
    found
}

/// The number of the line of FUSE in what the kernel says of an open file.
fn said(info: &str) -> Option<u32> {
    let line = info
        .lines()
        .find_map(|line| line.strip_prefix("fuse_connection:"))?;
    line.trim().parse().ok()
}

/// The process of `user` that answers through `line`. Where the kernel does not say which one does, the only AppImage that runs.
fn server_of(line: u32, user: u32, root: &Path, homes: &[String]) -> Option<Server> {
    let mut perhaps: Vec<Server> = Vec::new();
    for entry in fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|pid| pid.parse().ok()) else {
            continue;
        };
        let answers = answers(pid, line);
        if answers == Answers::No {
            continue;
        }
        let Some(server) = Running::of(pid).filter(|server| server.user == user) else {
            continue;
        };
        let path = server
            .program
            .metadata()
            .ok()
            .and_then(|meta| find(&server, &meta, root, homes));
        let Some(path) = path else {
            continue;
        };
        let server = Server { pid, path };
        if answers == Answers::Yes {
            return Some(server);
        }
        perhaps.push(server);
    }
    let first = perhaps.pop()?;
    let is_only = perhaps.iter().all(|other| other.path == first.path);
    is_only.then_some(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAPS: &str = "\
555b4c000000-555b4c001000 r--p 00000000 00:62 177                        /tmp/.mount_ElectrCGFiHn/usr/bin/python3.14
7f2a10000000-7f2a10021000 rw-p 00000000 00:00 0
7f2a14000000-7f2a14028000 r--p 00000000 fd:01 9306                       /usr/lib64/libc.so.6
7f2a15000000-7f2a15028000 r--p 00000000 00:1f 42                         /tmp/.mount_My app/x y
";

    #[test]
    fn a_program_is_followed_to_the_line_that_it_comes_through() {
        let line = |path| line_of(MAPS.as_bytes(), path);
        assert_eq!(
            line("/tmp/.mount_ElectrCGFiHn/usr/bin/python3.14"),
            Some(0x62)
        );
        assert_eq!(line("/tmp/.mount_My app/x y"), Some(0x1f));
        // On a real disk, whatever its path is, not there, or the end of another.
        assert_eq!(line("/usr/lib64/libc.so.6"), None);
        assert_eq!(line("/tmp/.mount_ElectrCGFiHn/AppRun"), None);
        assert_eq!(line("/usr/bin/python3.14"), None);
    }

    #[test]
    fn the_kernel_says_which_line_a_file_is() {
        let info = "pos:\t0\nflags:\t02100002\nmnt_id:\t38\nino:\t177\nfuse_connection:\t98\n";
        assert_eq!(said(info), Some(98));
        assert_eq!(said("pos:\t0\nflags:\t02100002\n"), None);
    }

    #[test]
    fn whoever_opened_no_line_answers_through_none() {
        assert_eq!(answers(std::process::id(), 98), Answers::No);
        let ours = Running::of(std::process::id()).unwrap();
        assert_eq!(Images::default().of(&ours, Path::new("/"), &[]), None);
    }
}
