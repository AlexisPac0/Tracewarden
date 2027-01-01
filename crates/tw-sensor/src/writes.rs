//! The writes source: tells when a file is not what its name says any more, but noise, as after ransomware (TW-FIL-007,
//! ADR 0029).
//!
//! The kernel tells us after each file that was written is closed, on the file systems of the homes. Nobody waits. The start of
//! those whose name promises something is read, and its bytes are counted: `noise.rs` holds no more than that.
//!
//! **Asking the kernel for whole file systems takes `CAP_SYS_ADMIN`**: it is done once, at the start ([`Closings::open`]). A home
//! that is mounted later is not watched.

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
use crate::noise;
use crate::reserve::Reserves;
use crate::scripts;
use crate::skills;

/// The `source` of every event of this module.
pub const SOURCE: &str = "fanotify.writes";

/// The `action` of every event of this module.
pub const ACTION: &str = "write";

/// Longest wait before looking at whether to stop, in milliseconds.
const TICK: u16 = 500;

/// Least time between two warnings about files that were missed.
const WARN_INTERVAL: Duration = Duration::from_secs(60);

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
    /// Starts reading what `closings` tells, from a new thread. `recent` says what a process was after its end. Skills of assistants that are written are given to `skills`.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(
        config: WritesConfig,
        closings: Closings,
        recent: Recent,
        skills: Option<skills::Teller>,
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
            reserves: Reserves::default(),
            skills,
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
    reserves: Reserves,
    skills: Option<skills::Teller>,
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
        if self.skills.is_some() && skills::Teller::wants(&path) {
            self.skill(event, file, path);
            return;
        }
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
        let actor = self.who(pid, running, owner);
        if !self.reserves.take(actor.uid) {
            return;
        }
        let Ok(path) = FilePath::new(readable(path.as_os_str())) else {
            return;
        };
        let parent = actor.ppid.unwrap_or_default();
        let script = scripts::of(&self.recent, pid, parent, &actor.exe);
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
                    script,
                    assistant: None,
                }),
            },
            container: None,
            caused_by: None,
            seals: Vec::new(),
        });
    }

    /// The text of a skill was written at `path`.
    fn skill(&mut self, event: &FanotifyEvent, file: BorrowedFd<'_>, path: PathBuf) {
        let pid = u32::try_from(event.pid()).unwrap_or(0);
        let running = Running::of(pid);
        let Ok(owner) = fstat(file).map(|meta| meta.st_uid) else {
            return;
        };
        let actor = self.who(pid, running, owner);
        let parent = actor.ppid.unwrap_or_default();
        let script = scripts::of(&self.recent, pid, parent, &actor.exe);
        if let Some(skills) = &self.skills {
            skills.arrives(path, actor, script);
        }
    }

    /// Who the process `pid` is, or was. If nobody knows, all that is said is that the file is one of `owner`.
    fn who(&mut self, pid: u32, running: Option<Running>, owner: u32) -> Process {
        match running {
            Some(running) => self.actor(pid, &running),
            None => self.gone(pid).unwrap_or_else(|| Process {
                pid,
                ppid: None,
                uid: owner,
                exe: self.unknown.clone(),
            }),
        }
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
