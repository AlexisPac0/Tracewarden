//! The writes source: tells when a file is not what its name says any more, but noise, as after ransomware (TW-FIL-007,
//! ADR 0029).
//!
//! The kernel tells us after each file that was written is closed, on the file systems of the homes. Nobody waits. The start of
//! those whose name promises something is read, and its bytes are counted: `noise.rs` holds no more than that.
//!
//! **Asking the kernel for whole file systems takes `CAP_SYS_ADMIN`**: it is done once, at the start ([`Closings::open`]). A home
//! that is mounted later is not watched.

mod noise;

use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::fcntl::AT_FDCWD;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::fanotify::{EventFFlags, Fanotify, FanotifyEvent, InitFlags, MarkFlags, MaskFlags};
use nix::sys::stat::fstat;
use nix::sys::uio::pread;
use tw_program::{Programs, Running, homes_of, machine, readable};
use tw_schema::{
    Action, Body, Event, EventId, FilePath, FileTarget, Hostname, Process, Source, Target,
    Timestamp,
};

use crate::client::EventSender;
use crate::exec::{Recent, UNKNOWN};

/// The `source` of every event of this module.
pub const SOURCE: &str = "fanotify.writes";

/// The `action` of every event of this module.
pub const ACTION: &str = "write";

/// Longest wait before looking at whether to stop, in milliseconds.
const TICK: u16 = 500;

/// Files that can be told at once for one user. There may be a hundred thousand.
const RESERVE: u32 = 256;

/// How long the reserve takes to grow by one. It always does: were it empty until some moment, a second program would encrypt
/// unseen until then.
const REFILL: Duration = Duration::from_millis(250);

/// Least time between two warnings about files that were missed.
const WARN_INTERVAL: Duration = Duration::from_secs(60);

/// Most users counted. Past it, those whose reserve is full are forgotten.
const MAX_USERS: usize = 1024;

/// How long to wait for the programs source to say what a process was, when it is gone already: both hear of it from
/// the kernel, and either can be first.
const PATIENCE: Duration = Duration::from_millis(20);

/// Settings of [`Writes`]. Start from [`WritesConfig::default`] and change what you need.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WritesConfig {
    /// The folder programs and homes are in, to find the true path of a program (default `/`).
    pub system: PathBuf,
}

impl Default for WritesConfig {
    fn default() -> Self {
        Self {
            system: machine().to_owned(),
        }
    }
}

/// The line on which the kernel tells which files were written.
#[derive(Debug)]
pub struct Closings(Fanotify);

impl Closings {
    /// Opens it for the file systems of these folders. To be done first, so that the right can be given up
    /// ([`crate::rights::give_up_those_of_the_start`]). A folder that is not there is left out.
    ///
    /// # Errors
    ///
    /// Fails without the right, or when none of the folders can be watched.
    pub fn open(folders: &[PathBuf]) -> io::Result<Self> {
        let init = InitFlags::FAN_CLASS_NOTIF | InitFlags::FAN_CLOEXEC | InitFlags::FAN_NONBLOCK;
        // Reading a file must not change when it was last read.
        let files = EventFFlags::O_RDONLY
            | EventFFlags::O_LARGEFILE
            | EventFFlags::O_CLOEXEC
            | EventFFlags::O_NONBLOCK
            | EventFFlags::O_NOATIME;
        let line = Fanotify::init(init, files)?;
        let mut last = io::Error::from(io::ErrorKind::NotFound);
        let mut watched = 0;
        for folder in folders {
            let how = MarkFlags::FAN_MARK_ADD | MarkFlags::FAN_MARK_FILESYSTEM;
            match line.mark(how, MaskFlags::FAN_CLOSE_WRITE, AT_FDCWD, Some(folder)) {
                Ok(()) => watched += 1,
                Err(Errno::ENOENT) => {}
                Err(error) => {
                    let path = readable(folder.as_os_str());
                    tracing::warn!(path = %path.escape_debug(), %error, "files written there are not watched");
                    last = error.into();
                }
            }
        }
        match watched {
            0 => Err(last),
            _ => Ok(Self(line)),
        }
    }

    /// The same for the homes of this machine.
    ///
    /// # Errors
    ///
    /// As [`Closings::open`].
    pub fn of_homes() -> io::Result<Self> {
        let homes: Vec<PathBuf> = homes_of(Path::new("/"))
            .into_iter()
            .map(PathBuf::from)
            .collect();
        Self::open(&homes)
    }
}

/// The running source. Stop it with [`Writes::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct Writes {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Writes {
    /// Starts reading what `closings` tells, from a new thread. `recent` says what a process was after its end.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(
        config: WritesConfig,
        closings: Closings,
        recent: Recent,
        sender: EventSender,
    ) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let mut teller = Teller {
            host: crate::host::this_host().map_err(io::Error::other)?,
            source: Source::new(SOURCE).map_err(io::Error::other)?,
            action: Action::new(ACTION).map_err(io::Error::other)?,
            unknown: FilePath::new(UNKNOWN).map_err(io::Error::other)?,
            system: config.system,
            programs: Programs::default(),
            recent,
            sender,
            reserves: HashMap::new(),
            warned: None,
        };
        let stopping = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("tw-sensor-writes".to_owned())
            .spawn(move || {
                while !stopping.load(Ordering::SeqCst) {
                    teller.read_all(&closings);
                }
            })?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    /// Stops telling. Call it before the client stops.
    pub fn stop(mut self) {
        self.shut_down();
    }

    fn shut_down(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            crate::thread::join_soon(thread, "writes");
        }
    }
}

impl Drop for Writes {
    fn drop(&mut self) {
        self.shut_down();
    }
}

/// How many files can still be told for a user.
#[derive(Debug, Clone, Copy)]
struct Reserve {
    left: u32,
    /// When it last grew.
    since: Instant,
}

impl Reserve {
    fn full(now: Instant) -> Self {
        Self {
            left: RESERVE,
            since: now,
        }
    }

    /// Takes one, if there is any at `now`.
    fn take(&mut self, now: Instant) -> bool {
        self.grow(now);
        let is_there = self.left > 0;
        self.left = self.left.saturating_sub(1);
        is_there
    }

    fn grow(&mut self, now: Instant) {
        let passed = now.saturating_duration_since(self.since).as_nanos() / REFILL.as_nanos();
        let grown = u32::try_from(passed).unwrap_or(u32::MAX);
        if self.left.saturating_add(grown) >= RESERVE {
            *self = Self::full(now);
        } else {
            self.left += grown;
            self.since += REFILL * grown;
        }
    }
}

struct Teller {
    host: Hostname,
    source: Source,
    action: Action,
    unknown: FilePath,
    system: PathBuf,
    programs: Programs,
    recent: Recent,
    sender: EventSender,
    /// What is left to each user.
    reserves: HashMap<u32, Reserve>,
    /// When it was last said that some were missed.
    warned: Option<Instant>,
}

impl Teller {
    /// Waits a moment to be told, and looks at each file.
    fn read_all(&mut self, closings: &Closings) {
        let mut wait = [PollFd::new(closings.0.as_fd(), PollFlags::POLLIN)];
        if !matches!(poll(&mut wait, PollTimeout::from(TICK)), Ok(1..)) {
            return;
        }
        match closings.0.read_events() {
            Ok(events) => {
                for event in &events {
                    self.look(event);
                }
            }
            Err(Errno::EINTR | Errno::EAGAIN) => {}
            // A file that could not be opened for us, for example. The next may do better.
            Err(error) => {
                tracing::debug!(%error, "cannot see a file that was written");
                thread::sleep(Duration::from_millis(10));
            }
        }
    }

    fn look(&mut self, event: &FanotifyEvent) {
        let Some(file) = event.fd() else {
            self.warn();
            return;
        };
        let Some(path) = path_of(file) else {
            return;
        };
        let name = path.file_name().map(readable).unwrap_or_default();
        if !noise::has_a_promise(&name) {
            return;
        }
        // Who it is comes first: it may not be there for long.
        let pid = u32::try_from(event.pid()).unwrap_or(0);
        if pid == std::process::id() {
            return;
        }
        let running = Running::of(pid);
        if !is_scrambled(file) {
            return;
        }
        let Ok(owner) = fstat(file).map(|meta| meta.st_uid) else {
            return;
        };
        let was = match running {
            Some(_) => None,
            None => self.gone(pid),
        };
        let user = running.as_ref().map(|running| running.user);
        let user = user.or(was.as_ref().map(|was| was.uid)).unwrap_or(owner);
        if !self.may_tell(user) {
            return;
        }
        let actor = match running {
            Some(running) => self.actor(pid, &running),
            None => was.unwrap_or_else(|| Process {
                pid,
                ppid: None,
                uid: owner,
                exe: self.unknown.clone(),
            }),
        };
        let Ok(path) = FilePath::new(readable(path.as_os_str())) else {
            return;
        };
        self.sender.send(&Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: self.source.clone(),
            action: self.action.clone(),
            body: Body::Act {
                actor,
                target: Target::File(FileTarget {
                    path,
                    secret: None,
                    scrambled: true,
                }),
            },
            container: None,
            caused_by: None,
        });
    }

    /// Who wrote the file.
    fn actor(&mut self, pid: u32, running: &Running) -> Process {
        let homes = homes_of(&self.system);
        let path = self.programs.path(running, &self.system, &homes);
        Process {
            pid,
            ppid: Some(running.parent),
            uid: running.user,
            exe: FilePath::new(path).unwrap_or_else(|_| self.unknown.clone()),
        }
    }

    /// What a process was that is gone already, if its start was seen.
    fn gone(&self, pid: u32) -> Option<Process> {
        if self.recent.is_empty() {
            return None;
        }
        self.recent.get(pid).or_else(|| {
            thread::sleep(PATIENCE);
            self.recent.get(pid)
        })
    }

    /// Whether one more file can be told for this user.
    fn may_tell(&mut self, user: u32) -> bool {
        let now = Instant::now();
        if self.reserves.len() >= MAX_USERS && !self.reserves.contains_key(&user) {
            self.reserves.retain(|_, reserve| {
                reserve.grow(now);
                reserve.left < RESERVE
            });
        }
        let reserve = self.reserves.entry(user).or_insert(Reserve::full(now));
        reserve.take(now)
    }

    fn warn(&mut self) {
        if self
            .warned
            .is_none_or(|last| last.elapsed() >= WARN_INTERVAL)
        {
            self.warned = Some(Instant::now());
            tracing::warn!("files are written faster than they can be looked at: some were not");
        }
    }
}

/// Where an open file is by now, whatever it was called when it was opened.
fn path_of(file: BorrowedFd<'_>) -> Option<PathBuf> {
    fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()
}

fn is_scrambled(file: BorrowedFd<'_>) -> bool {
    let mut start = [0; noise::START];
    // On a disk, a read gives all there is, up to what was asked.
    pread(file, &mut start, 0).is_ok_and(|size| noise::is_scrambled(&start[..size]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reserve_is_large_at_first_and_never_dry_for_long() {
        let start = Instant::now();
        let mut reserve = Reserve::full(start);
        let taken = |reserve: &mut Reserve, at: Duration, tries: u32| {
            (0..tries).filter(|_| reserve.take(start + at)).count()
        };
        assert_eq!(taken(&mut reserve, Duration::ZERO, 1000), 256);
        assert_eq!(taken(&mut reserve, Duration::from_millis(249), 10), 0);
        // A second program, a second later: the rule and the pause need no more.
        assert_eq!(taken(&mut reserve, Duration::from_secs(1), 1000), 4);
        assert_eq!(taken(&mut reserve, Duration::from_millis(1100), 10), 0);
        assert_eq!(taken(&mut reserve, Duration::from_millis(1250), 10), 1);
        assert_eq!(taken(&mut reserve, Duration::from_secs(3600), 1000), 256);
    }
}
