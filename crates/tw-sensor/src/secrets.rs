//! The secrets source: tells which program opens the passwords of a browser, a private key, a keyring or a token
//! of a developer (TW-FIL-004, ADR 0022, ADR 0028).
//!
//! The kernel asks before it opens one of these files, and the program waits for the answer. It is always yes. Three
//! threads share the work, so that nobody waits for a disk:
//!
//! - **the gate** answers. It reads what `/proc` says of the program, answers, and hands the rest over;
//! - **the teller** finds out which program it really is, and sends the event;
//! - **the scout** looks every 30 seconds for new files to watch.
//!
//! **If the gate stopped answering, programs would be stuck**: it shows that it is well at each turn, and the
//! process ends if it does not. The kernel then lets everyone through. If the whole process is frozen,
//! systemd ends it ([`crate::watchdog`]).

mod places;

use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::fcntl::AT_FDCWD;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::fanotify::{
    EventFFlags, Fanotify, FanotifyEvent, FanotifyResponse, InitFlags, MarkFlags, MaskFlags,
    Response,
};
use nix::sys::stat::fstat;
use tw_os::pairs::Pairs;
use tw_program::{Programs, Running, homes_of, machine, readable};
use tw_schema::{
    Action, Body, Event, EventId, FilePath, FileTarget, Hostname, Process, Secret, Source, Target,
    Timestamp,
};

use crate::assistants;
use crate::client::EventSender;
use crate::exec::Recent;
use crate::files::Alive;
use crate::scripts;
use places::{FileId, Watched};

/// The `source` of every event of this module.
pub const SOURCE: &str = "fanotify.secrets";

/// The `action` of every event of this module.
pub const ACTION: &str = "open";

/// Longest wait of a thread before it looks at whether to stop.
const TICK: Duration = Duration::from_millis(500);

/// How long the gate may be silent. It answers in microseconds.
const STUCK_AFTER: Duration = Duration::from_secs(5);

/// Openings handed over and not told yet. Each holds a file open, and there are only so many.
const QUEUE: usize = 128;

/// Most readers remembered so as not to be told twice.
const MAX_TOLD: usize = 4096;

/// Least time between two warnings about what was missed.
const WARN_INTERVAL: Duration = Duration::from_secs(60);

/// Settings of [`Secrets`]. Start from [`SecretsConfig::default`] and change what you need.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SecretsConfig {
    /// The folder homes and `/etc/passwd` are in (default `/`).
    pub root: PathBuf,
    /// The folder programs are in (default `/`): a test gives another to homes, and runs real programs.
    pub system: PathBuf,
    /// Time between two searches for new secrets (default 30 s).
    pub interval: Duration,
    /// How long the same program, user and file are not told again (default 10 min).
    pub quiet: Duration,
    /// The programs that started lately, to name what an interpreter runs.
    pub recent: Recent,
}

impl Default for SecretsConfig {
    fn default() -> Self {
        Self {
            root: PathBuf::from("/"),
            system: machine().to_owned(),
            interval: Duration::from_secs(30),
            quiet: Duration::from_secs(600),
            recent: Recent::default(),
        }
    }
}

/// The line to the kernel. Opening it takes `CAP_SYS_ADMIN`; using it does not.
#[derive(Debug)]
pub struct Gate(Fanotify);

impl Gate {
    /// Opens the line. To be done first, so that the right can be given up
    /// ([`crate::rights::give_up_those_of_the_start`]).
    ///
    /// # Errors
    ///
    /// Fails without the right, or on a kernel that cannot ask.
    pub fn open() -> io::Result<Self> {
        let init = InitFlags::FAN_CLASS_CONTENT | InitFlags::FAN_CLOEXEC | InitFlags::FAN_NONBLOCK;
        // The kernel opens the file for us too. A pipe with nobody at the other end must not hold it.
        let files = EventFFlags::O_RDONLY
            | EventFFlags::O_LARGEFILE
            | EventFFlags::O_CLOEXEC
            | EventFFlags::O_NONBLOCK;
        Ok(Self(Fanotify::init(init, files)?))
    }

    /// Asks to be asked about a file, or about each file of a folder.
    fn mark(&self, file: &File, is_folder: bool) -> io::Result<()> {
        let mut mask = MaskFlags::FAN_OPEN_PERM;
        if is_folder {
            mask |= MaskFlags::FAN_EVENT_ON_CHILD;
        }
        let path = places::itself(file);
        self.0
            .mark(MarkFlags::FAN_MARK_ADD, mask, AT_FDCWD, Some(path.as_str()))?;
        Ok(())
    }
}

/// The running source. Stop it with [`Secrets::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct Secrets {
    stop: Arc<AtomicBool>,
    alive: Alive,
    threads: Vec<JoinHandle<()>>,
}

/// An opening, as the gate saw it.
#[derive(Debug)]
struct Opened {
    time: Timestamp,
    file: FileId,
    /// Its path as the kernel gives it: exact but for the start, in another mount namespace.
    path: PathBuf,
    running: Running,
}

/// What the gate could not hand over, for the log.
#[derive(Debug, Default)]
struct Missed {
    /// The queue of the kernel was full.
    overflows: AtomicU64,
    /// Ours was.
    dropped: AtomicU64,
}

impl Secrets {
    /// Starts watching, with a gate opened before. `pairs` is shared with [`crate::connect::Connections`]: a process that goes to the Internet too is told, even if its
    /// program was a moment ago (ADR 0047).
    ///
    /// # Errors
    ///
    /// Fails if a thread cannot be started.
    pub fn start(
        config: SecretsConfig,
        gate: Gate,
        sender: EventSender,
        pairs: Pairs,
    ) -> io::Result<Self> {
        let mut secrets = Self {
            stop: Arc::new(AtomicBool::new(false)),
            alive: Alive::new(),
            threads: Vec::new(),
        };
        let gate = Arc::new(gate);
        let watched = Arc::new(Mutex::new(Arc::new(Watched::default())));
        let missed = Arc::new(Missed::default());
        let (hand_over, opened) = mpsc::sync_channel(QUEUE);

        let teller = Teller {
            host: crate::host::this_host().map_err(io::Error::other)?,
            source: Source::new(SOURCE).map_err(io::Error::other)?,
            action: Action::new(ACTION).map_err(io::Error::other)?,
            root: config.root.clone(),
            system: config.system.clone(),
            quiet: config.quiet,
            recent: config.recent.clone(),
            watched: Arc::clone(&watched),
            sender,
            programs: Programs::default(),
            told: HashMap::new(),
            pairs,
            missed: Arc::clone(&missed),
            warned: None,
        };
        let stop = Arc::clone(&secrets.stop);
        secrets.spawn("tell", move || teller.run(&opened, &stop))?;

        let keeper = Keeper {
            gate: Arc::clone(&gate),
            watched: Arc::clone(&watched),
            hand_over,
            missed,
            alive: secrets.alive.clone(),
            stop: Arc::clone(&secrets.stop),
        };
        secrets.spawn("gate", move || keeper.run())?;

        let stop = Arc::clone(&secrets.stop);
        secrets.spawn("scout", move || scout(&config, &gate, &watched, &stop))?;
        Ok(secrets)
    }

    fn spawn(&mut self, name: &str, run: impl FnOnce() + Send + 'static) -> io::Result<()> {
        let thread = thread::Builder::new()
            .name(format!("tw-secrets-{name}"))
            .spawn(run)?;
        self.threads.push(thread);
        Ok(())
    }

    /// Whether nobody answers any more: programs are waiting, and only the end of this process frees them.
    #[must_use]
    pub fn is_stuck(&self) -> bool {
        self.alive.silence() > STUCK_AFTER
    }

    /// Stops watching. Whoever is waiting is let through.
    pub fn stop(mut self) {
        self.shut_down();
    }

    fn shut_down(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for thread in self.threads.drain(..) {
            crate::thread::join_soon(thread, "secrets");
        }
    }
}

impl Drop for Secrets {
    fn drop(&mut self) {
        self.shut_down();
    }
}

/// The latest of what is watched. Held for no longer than it takes to copy a pointer.
fn latest(watched: &Mutex<Arc<Watched>>) -> Arc<Watched> {
    // Replaced as a whole, so valid even if a writer panicked while holding the lock.
    Arc::clone(&watched.lock().unwrap_or_else(PoisonError::into_inner))
}

/// The thread that answers.
struct Keeper {
    gate: Arc<Gate>,
    watched: Arc<Mutex<Arc<Watched>>>,
    hand_over: SyncSender<Opened>,
    missed: Arc<Missed>,
    alive: Alive,
    stop: Arc<AtomicBool>,
}

impl Keeper {
    fn run(self) {
        while !self.stop.load(Ordering::SeqCst) {
            self.alive.mark();
            self.answer_all(TICK);
        }
        // Nobody asks any more, then whoever asked before is answered.
        let flush = MarkFlags::FAN_MARK_FLUSH;
        let none: Option<&str> = None;
        if let Err(error) = self.gate.0.mark(flush, MaskFlags::empty(), AT_FDCWD, none) {
            tracing::error!(%error, "cannot stop being asked about secrets");
        }
        self.answer_all(Duration::ZERO);
    }

    /// Waits up to `wait` to be asked, and answers.
    fn answer_all(&self, wait: Duration) {
        let wait = PollTimeout::try_from(wait).unwrap_or(PollTimeout::ZERO);
        let mut asked = [PollFd::new(self.gate.0.as_fd(), PollFlags::POLLIN)];
        if !matches!(poll(&mut asked, wait), Ok(1..)) {
            return;
        }
        loop {
            match self.gate.0.read_events() {
                Ok(events) if events.is_empty() => return,
                Ok(events) => {
                    for event in &events {
                        self.answer(event);
                    }
                }
                Err(Errno::EINTR) => {}
                Err(Errno::EAGAIN) => return,
                // The kernel could not open the file for us, and refused it to the program: too many are open,
                // for example. The next may do better.
                Err(error) => {
                    tracing::error!(%error, "cannot see who opens a secret");
                    return;
                }
            }
        }
    }

    fn answer(&self, event: &FanotifyEvent) {
        let Some(file) = event.fd() else {
            self.missed.overflows.fetch_add(1, Ordering::Relaxed);
            return;
        };
        // Before the answer, only `/proc` is read: the program waits.
        let opened = self.note(event);
        let yes = FanotifyResponse::new(file, Response::FAN_ALLOW);
        if let Err(error) = self.gate.0.write_response(yes) {
            tracing::error!(%error, "cannot answer about a secret");
        }
        if let Some(opened) = opened {
            if self.hand_over.try_send(opened).is_err() {
                self.missed.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Notes who opens the file, if it may be a secret.
    fn note(&self, event: &FanotifyEvent) -> Option<Opened> {
        let pid = u32::try_from(event.pid()).ok()?;
        if pid == std::process::id() {
            return None;
        }
        let file = event.fd()?;
        let meta = fstat(file).ok()?;
        #[allow(clippy::unnecessary_cast, reason = "their size depends on the machine")]
        let id: FileId = (meta.st_dev as u64, meta.st_ino as u64);
        let path = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()?;
        // One that took the place of a secret since the last search is known by its name.
        let is_known = latest(&self.watched).files.contains_key(&id);
        if !is_known && !places::may_be(&path) {
            return None;
        }
        let running = Running::of(pid)?;
        Some(Opened {
            time: Timestamp::now(),
            file: id,
            path,
            running,
        })
    }
}

/// The thread that tells.
struct Teller {
    host: Hostname,
    source: Source,
    action: Action,
    root: PathBuf,
    system: PathBuf,
    quiet: Duration,
    recent: Recent,
    watched: Arc<Mutex<Arc<Watched>>>,
    sender: EventSender,
    programs: Programs,
    /// When each reader was told: the program, the user and the file.
    told: HashMap<(String, u32, String), Instant>,
    /// The processes that opened one, and those that went to the Internet.
    pairs: Pairs,
    missed: Arc<Missed>,
    /// When what was missed was last reported, and how much of it.
    warned: Option<(Instant, u64)>,
}

impl Teller {
    fn run(mut self, opened: &Receiver<Opened>, stop: &AtomicBool) {
        loop {
            match opened.recv_timeout(TICK) {
                Ok(opened) => self.tell(&opened),
                Err(RecvTimeoutError::Timeout) if !stop.load(Ordering::SeqCst) => {}
                // The gate is closed, or has nothing left.
                Err(_) => return,
            }
            self.warn();
        }
    }

    fn tell(&mut self, opened: &Opened) {
        let Some((secret, path)) = self.secret(opened) else {
            return;
        };
        let exe = self
            .programs
            .path(&opened.running, &self.system, &homes_of(&self.root));
        let (Ok(exe), Ok(file)) = (FilePath::new(&exe), FilePath::new(&path)) else {
            tracing::warn!(
                "a secret was opened by a program whose path cannot be told: it is too long"
            );
            return;
        };
        let running = &opened.running;
        let script = scripts::of(&self.recent, running.pid, running.parent, &exe);
        let assistant = assistants::of(&self.recent, running.parent, &exe, script.as_ref());
        let runs = script.as_ref().unwrap_or(&exe).as_str();
        // What someone did a moment ago says nothing of what their assistant does.
        let runs = match &assistant {
            Some(name) => format!("{runs} for {}", name.as_str()),
            None => runs.to_owned(),
        };
        let reader = (runs, running.user, path);
        let now = Instant::now();
        let is_known = self
            .told
            .get(&reader)
            .is_some_and(|last| now - *last < self.quiet);
        let actor = Process {
            pid: opened.running.pid,
            ppid: Some(opened.running.parent),
            uid: opened.running.user,
            exe,
        };
        let event = Event {
            id: EventId::generate(),
            time: opened.time,
            host: self.host.clone(),
            source: self.source.clone(),
            action: self.action.clone(),
            body: Body::Act {
                actor: actor.clone(),
                target: Target::File(FileTarget {
                    path: file,
                    secret: Some(secret),
                    scrambled: false,
                    script,
                    assistant,
                }),
            },
            container: None,
            caused_by: None,
            seals: Vec::new(),
        };
        // If the queue is full, it is dropped and counted, and told at the next opening.
        let is_told = !is_known && self.sender.send(&event);
        let untold = (!is_told).then_some(event);
        for event in self.pairs.opened(&actor, &reader.2, untold, now) {
            self.sender.send(&event);
        }
        if is_told {
            if self.told.len() >= MAX_TOLD {
                let quiet = self.quiet;
                self.told.retain(|_, last| now - *last < quiet);
            }
            if self.told.len() < MAX_TOLD {
                self.told.insert(reader, now);
            }
        }
    }

    /// The secret that was opened, and where it is; `None` if it is not one after all.
    fn secret(&self, opened: &Opened) -> Option<(Secret, String)> {
        let watched = latest(&self.watched);
        if let Some(found) = watched.files.get(&opened.file) {
            return Some(found.clone());
        }
        let name = opened.path.file_name()?.to_str()?;
        watched.folders.iter().find_map(|(folder, (kind, _))| {
            let path = format!("{folder}/{name}");
            let here = self.root.join(path.trim_start_matches('/'));
            (kind.has(name) && places::id(&here) == Some(opened.file))
                .then_some((kind.secret(), path))
        })
    }

    /// Says what was missed, from time to time.
    fn warn(&mut self) {
        let overflows = self.missed.overflows.load(Ordering::Relaxed);
        let dropped = self.missed.dropped.load(Ordering::Relaxed);
        let (last, before) = match self.warned {
            Some((last, before)) => (Some(last), before),
            None => (None, 0),
        };
        if overflows + dropped > before && last.is_none_or(|last| last.elapsed() >= WARN_INTERVAL) {
            self.warned = Some((Instant::now(), overflows + dropped));
            tracing::error!(
                overflows,
                dropped,
                "secrets are opened faster than they can be told: some readers are not known"
            );
        }
    }
}

/// The thread that looks for new secrets.
fn scout(config: &SecretsConfig, gate: &Gate, watched: &Mutex<Arc<Watched>>, stop: &AtomicBool) {
    let mut told = BTreeSet::new();
    let mut count = None;
    while !stop.load(Ordering::SeqCst) {
        let before = latest(watched);
        let now = places::look(
            &config.root,
            &before,
            &mut |file, is_folder| gate.mark(file, is_folder),
            &mut |path, error| {
                // Links that Chrome leaves beside its profiles while it runs, which lead to none, and those of the Steam of Flatpak to the browsers of
                // the home, which are watched where they are.
                if path.contains("/Singleton") || path.contains("/com.valvesoftware.Steam/config/")
                {
                    return;
                }
                if told.insert(path.to_owned()) {
                    let path = readable(Path::new(path).as_os_str());
                    tracing::warn!(path = %path.escape_debug(), %error, "this secret is not watched");
                }
            },
        );
        if count != Some(now.files.len()) {
            count = Some(now.files.len());
            tracing::info!(files = now.files.len(), "watching who opens secrets");
        }
        *watched.lock().unwrap_or_else(PoisonError::into_inner) = Arc::new(now);
        let next = Instant::now() + config.interval;
        while !stop.load(Ordering::SeqCst) && Instant::now() < next {
            thread::sleep(TICK.min(next.saturating_duration_since(Instant::now())));
        }
    }
}
