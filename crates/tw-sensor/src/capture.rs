//! The capture source: tells which program opens a webcam or a microphone (TW-PHY-006, ADR 0023).
//!
//! The kernel tells it after the fact, and nobody waits: it does not ask for devices. That is enough here. A webcam
//! takes a good part of a second to give a picture, so whoever takes one is still there to be named.
//!
//! **This process never opens a device**, which would turn the webcam on: it is told who did, without being given
//! the device.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::fcntl::{AT_FDCWD, OFlag};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::fanotify::{EventFFlags, Fanotify, InitFlags, MarkFlags, MaskFlags};
use tw_program::{Programs, Running, homes_of, machine};
use tw_schema::{
    Action, Body, Event, EventId, FilePath, FileTarget, Hostname, Process, Secret, Source, Target,
    Timestamp,
};

use crate::client::EventSender;

/// The `source` of every event of this module.
pub const SOURCE: &str = "fanotify.capture";

/// The `action` of every event of this module.
pub const ACTION: &str = "open";

/// Longest wait before looking at whether to stop.
const TICK: Duration = Duration::from_millis(500);

/// To be told about a device by its number, not to be handed it (`FAN_REPORT_FID`, which the library does not
/// name).
const WITHOUT_THE_FILE: InitFlags = InitFlags::from_bits_retain(0x200);

/// Most programs remembered so as not to be told twice.
const MAX_TOLD: usize = 1024;

/// Settings of [`Capture`]. Start from [`CaptureConfig::default`] and change what you need.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CaptureConfig {
    /// The folder devices are in (default `/dev`).
    pub devices: PathBuf,
    /// Time between two searches for new devices (default 5 s).
    pub interval: Duration,
    /// How long the same program and user are not told again (default 10 min).
    pub quiet: Duration,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            devices: PathBuf::from("/dev"),
            interval: Duration::from_secs(5),
            quiet: Duration::from_secs(600),
        }
    }
}

/// The lines to the kernel, one for each kind of device: it does not say which device was opened in a way that can
/// be read here. Opening them takes `CAP_SYS_ADMIN`; using them does not.
#[derive(Debug)]
pub struct Lines {
    cameras: Fanotify,
    microphones: Fanotify,
}

impl Lines {
    /// Opens the lines. To be done first, so that the right can be given up
    /// ([`crate::rights::give_up_those_of_the_start`]).
    ///
    /// # Errors
    ///
    /// Fails without the right, or on a kernel older than 5.1.
    pub fn open() -> io::Result<Self> {
        let init = InitFlags::FAN_CLASS_NOTIF
            | InitFlags::FAN_CLOEXEC
            | InitFlags::FAN_NONBLOCK
            // Without the right, the kernel would open a line that never says who. This is refused instead.
            | InitFlags::FAN_UNLIMITED_MARKS
            | WITHOUT_THE_FILE;
        let line = || Fanotify::init(init, EventFFlags::O_RDONLY);
        Ok(Self {
            cameras: line()?,
            microphones: line()?,
        })
    }

    fn of(&self, kind: Secret) -> &Fanotify {
        match kind {
            Secret::Microphone => &self.microphones,
            _ => &self.cameras,
        }
    }
}

/// The kinds of devices.
const KINDS: [Secret; 2] = [Secret::Camera, Secret::Microphone];

/// The running source. Stop it with [`Capture::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct Capture {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Capture {
    /// Starts watching, with lines opened before.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(config: CaptureConfig, lines: Lines, sender: EventSender) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let watcher = Watcher {
            host: crate::host::this_host().map_err(io::Error::other)?,
            source: Source::new(SOURCE).map_err(io::Error::other)?,
            action: Action::new(ACTION).map_err(io::Error::other)?,
            config,
            lines,
            sender,
            stop: Arc::clone(&stop),
            devices: BTreeMap::new(),
            unwatched: BTreeSet::new(),
            programs: Programs::default(),
            told: HashMap::new(),
        };
        let thread = thread::Builder::new()
            .name("tw-sensor-capture".to_owned())
            .spawn(move || watcher.run())?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    /// Stops watching.
    pub fn stop(mut self) {
        self.shut_down();
    }

    fn shut_down(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            crate::thread::join_soon(thread, "capture");
        }
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.shut_down();
    }
}

/// A device that is watched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Device {
    kind: Secret,
    /// A device unplugged and plugged again has the same name and another inode.
    inode: u64,
}

struct Watcher {
    config: CaptureConfig,
    lines: Lines,
    sender: EventSender,
    host: Hostname,
    source: Source,
    action: Action,
    stop: Arc<AtomicBool>,
    /// By path.
    devices: BTreeMap<PathBuf, Device>,
    /// Those that cannot be watched, reported once each.
    unwatched: BTreeSet<PathBuf>,
    programs: Programs,
    /// When each program was told: its path, its user and the kind of device.
    told: HashMap<(String, u32, Secret), Instant>,
}

impl Watcher {
    fn run(mut self) {
        let mut searched: Option<Instant> = None;
        while !self.stop.load(Ordering::SeqCst) {
            if searched.is_none_or(|last| last.elapsed() >= self.config.interval) {
                self.search();
                searched = Some(Instant::now());
            }
            let rung = {
                let lines = KINDS.map(|kind| self.lines.of(kind).as_fd());
                let mut asked = lines.map(|line| PollFd::new(line, PollFlags::POLLIN));
                let wait = PollTimeout::try_from(TICK).unwrap_or(PollTimeout::ZERO);
                // Interrupted: it is asked again at the next turn.
                poll(&mut asked, wait).is_ok_and(|count| count > 0)
            };
            if rung {
                for kind in KINDS {
                    self.listen(kind);
                }
            }
        }
    }

    /// Watches the devices that appeared.
    fn search(&mut self) {
        let mut found = BTreeMap::new();
        for kind in KINDS {
            for path in devices(&self.config.devices, kind) {
                let Ok((file, inode)) = hold(&path) else {
                    continue;
                };
                let device = Device { kind, inode };
                if self.devices.get(&path) != Some(&device) {
                    if let Err(error) = self.mark(kind, &file) {
                        if self.unwatched.insert(path.clone()) {
                            tracing::error!(path = %path.display(), %error, "who opens this is NOT WATCHED");
                        }
                        continue;
                    }
                    self.unwatched.remove(&path);
                    tracing::info!(path = %path.display(), kind = kind.as_str(), "watching who opens this");
                }
                found.insert(path, device);
            }
        }
        self.devices = found;
    }

    fn mark(&self, kind: Secret, device: &File) -> io::Result<()> {
        let path = format!("/proc/self/fd/{}", device.as_raw_fd());
        let flags = MarkFlags::FAN_MARK_ADD;
        let line = self.lines.of(kind);
        line.mark(flags, MaskFlags::FAN_OPEN, AT_FDCWD, Some(path.as_str()))?;
        Ok(())
    }

    /// Reads who opened devices of this kind.
    fn listen(&mut self, kind: Secret) {
        loop {
            let events = match self.lines.of(kind).read_events() {
                Ok(events) if events.is_empty() => return,
                Ok(events) => events,
                Err(Errno::EINTR) => continue,
                Err(Errno::EAGAIN) => return,
                Err(error) => {
                    tracing::error!(%error, "cannot see who opens a device");
                    return;
                }
            };
            if events
                .iter()
                .any(|e| e.mask().contains(MaskFlags::FAN_Q_OVERFLOW))
            {
                tracing::error!(
                    "devices are opened faster than they can be told: some programs are not known"
                );
            }
            // All of them first: some may be gone by the time the first is told.
            let opened: Vec<(Running, Option<PathBuf>)> = events
                .iter()
                .filter_map(|event| u32::try_from(event.pid()).ok())
                .filter(|pid| *pid != 0 && *pid != std::process::id())
                .filter_map(|pid| Some((Running::of(pid)?, self.held_by(pid, kind))))
                .collect();
            for (running, path) in opened {
                self.tell(kind, &running, path);
            }
        }
    }

    /// The device of this kind that the process has open.
    fn held_by(&self, pid: u32, kind: Secret) -> Option<PathBuf> {
        let open = fs::read_dir(format!("/proc/{pid}/fd")).ok()?;
        open.filter_map(Result::ok)
            .filter_map(|entry| fs::read_link(entry.path()).ok())
            .find(|path| {
                self.devices
                    .get(path)
                    .is_some_and(|device| device.kind == kind)
            })
    }

    fn tell(&mut self, kind: Secret, running: &Running, held: Option<PathBuf>) {
        let root = machine();
        let exe = self.programs.path(running, root, &homes_of(root));
        let who = (exe, running.user, kind);
        let now = Instant::now();
        let quiet = self.config.quiet;
        if self.told.get(&who).is_some_and(|last| now - *last < quiet) {
            return;
        }
        // Closed already: the first of its kind stands for it.
        let first = || {
            let mut devices = self.devices.iter();
            let first = devices.find(|(_, device)| device.kind == kind);
            first.map(|(path, _)| path.clone())
        };
        let Some(path) = held.or_else(first) else {
            return;
        };
        let (Ok(exe), Ok(path)) = (FilePath::new(&who.0), FilePath::new(path.to_string_lossy()))
        else {
            tracing::warn!(
                "a device was opened by a program whose path cannot be told: it is too long"
            );
            return;
        };
        let event = Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: self.source.clone(),
            action: self.action.clone(),
            body: Body::Act {
                actor: Process {
                    pid: running.pid,
                    ppid: Some(running.parent),
                    uid: running.user,
                    exe,
                },
                target: Target::File(FileTarget {
                    path,
                    secret: Some(kind),
                    scrambled: false,
                }),
            },
            container: None,
            caused_by: None,
        };
        // If the queue is full, it is dropped and counted, and told at the next opening.
        if self.sender.send(&event) {
            if self.told.len() >= MAX_TOLD {
                self.told.retain(|_, last| now - *last < quiet);
            }
            if self.told.len() < MAX_TOLD {
                self.told.insert(who, now);
            }
        }
    }
}

/// The devices of a kind, by the names the kernel gives them: `video0`, and `snd/pcmC0D0c`, whose last letter
/// says that it records.
fn devices(folder: &Path, kind: Secret) -> Vec<PathBuf> {
    let (folder, is_one): (PathBuf, fn(&str) -> bool) = match kind {
        Secret::Microphone => (folder.join("snd"), |name| {
            name.starts_with("pcm") && name.ends_with('c')
        }),
        _ => (folder.to_owned(), |name| {
            let number = name.strip_prefix("video");
            number.is_some_and(|n| !n.is_empty() && n.bytes().all(|byte| byte.is_ascii_digit()))
        }),
    };
    // Without a webcam or a sound card, there is nothing to list.
    let Ok(entries) = fs::read_dir(folder) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_str().is_some_and(is_one))
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_char_device()))
        .map(|entry| entry.path())
        .collect();
    found.sort();
    found
}

/// Holds a device without opening it.
fn hold(path: &Path) -> io::Result<(File, u64)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlag::O_PATH | OFlag::O_NOFOLLOW).bits())
        .open(path)?;
    let inode = file.metadata()?.ino();
    Ok((file, inode))
}
