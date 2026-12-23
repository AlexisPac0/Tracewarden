//! The ports source: tells when a program starts to wait for others (TW-NET-002, ADR 0024).
//!
//! It reads the list of the kernel every 2 seconds, which is cheap, and looks for the program behind a port only when
//! the port was not there before. What it reads is written by the kernel, never by who waits.
//!
//! - **What it knew is kept on disk**, once `tw-core` has the events: a program is new once.
//! - **The first look of the first run is silent**: what waits is told, and known.
//! - **A port that nobody holds is told as well**: it is the kernel, or a program that hides.

mod known;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tw_program::sockets::{self, Socket};
use tw_program::{Programs, Running, homes_of, machine};
use tw_schema::{
    Action, Body, Event, EventId, FilePath, Hostname, PortTarget, Process, Protocol, Source,
    Target, Timestamp,
};

use crate::client::{EventSender, Offer, Settled};
use crate::store::Store;
use known::{Known, Place};

/// The `source` of every event of this module.
pub const SOURCE: &str = "scan.ports";

/// The program of a port that nobody holds.
pub const UNKNOWN: &str = "unknown";

/// Longest sleep between two checks for [`Ports::stop`].
const TICK: Duration = Duration::from_millis(50);

/// How long a stop waits for `tw-core` to have the last events.
const STOP_GRACE: Duration = Duration::from_millis(500);

/// How long a program that is known is not told again for the same place.
const QUIET: Duration = Duration::from_secs(600);

/// Settings of [`Ports`]. Start from [`PortsConfig::default`] and change what you need.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PortsConfig {
    /// The folder of the lists. Default `/proc/1/net`: this process has a network of its own, which is empty.
    pub net: PathBuf,
    /// Time between two looks (default 2 s).
    pub interval: Duration,
}

impl Default for PortsConfig {
    fn default() -> Self {
        Self {
            net: PathBuf::from("/proc/1/net"),
            interval: Duration::from_secs(2),
        }
    }
}

/// The running source. Stop it with [`Ports::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct Ports {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Ports {
    /// Starts looking from a new thread.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(config: PortsConfig, store: Store, sender: EventSender) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let known = known::load(&store);
        let watcher = Watcher {
            host: crate::host::this_host().map_err(io::Error::other)?,
            source: Source::new(SOURCE).map_err(io::Error::other)?,
            found: Action::new("found").map_err(io::Error::other)?,
            listen: Action::new("listen").map_err(io::Error::other)?,
            unknown: FilePath::new(UNKNOWN).map_err(io::Error::other)?,
            is_first_run: known.is_none(),
            known: known.unwrap_or_default(),
            config,
            store,
            sender,
            stop: Arc::clone(&stop),
            seen: None,
            unheld: HashSet::new(),
            told: HashMap::new(),
            programs: Programs::default(),
            settled: Settled::default(),
            offered: 0,
            // A machine without any port has a file too: the next run is not the first one.
            unsaved: true,
            save_failed: false,
            read_failed: false,
        };
        let thread = thread::Builder::new()
            .name("tw-sensor-ports".to_owned())
            .spawn(move || watcher.run())?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    /// Stops looking, and waits a moment for `tw-core` to have the last events. Call it before the client stops.
    pub fn stop(mut self) {
        self.shut_down();
    }

    fn shut_down(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            crate::thread::join_soon(thread, "ports");
        }
    }
}

impl Drop for Ports {
    fn drop(&mut self) {
        self.shut_down();
    }
}

struct Watcher {
    config: PortsConfig,
    store: Store,
    sender: EventSender,
    host: Hostname,
    source: Source,
    found: Action,
    listen: Action,
    unknown: FilePath,
    stop: Arc<AtomicBool>,
    is_first_run: bool,
    known: Known,
    /// Those of the last look. `None` before the first.
    seen: Option<HashSet<Socket>>,
    /// Those of them that nobody held, with whether they were there at the first look.
    unheld: HashSet<(Socket, bool)>,
    /// When each place was told.
    told: HashMap<Place, Instant>,
    programs: Programs,
    settled: Settled,
    /// How many events were put in the queue.
    offered: u64,
    /// Whether `known` is not on disk as it is here.
    unsaved: bool,
    /// Whether the last write failed, so the failure is reported once.
    save_failed: bool,
    /// The same for the last look.
    read_failed: bool,
}

impl Watcher {
    fn run(mut self) {
        while !self.stopping() {
            match read(&self.config.net) {
                Ok(open) => {
                    self.read_failed = false;
                    self.look(open);
                }
                Err(error) => {
                    if !self.read_failed {
                        tracing::error!(%error, "who waits on a port is NOT WATCHED");
                    }
                    self.read_failed = true;
                }
            }
            self.wait(self.config.interval);
        }
        // Whatever `tw-core` does not have by then is new again for the next run.
        let deadline = Instant::now() + STOP_GRACE;
        while self.unsaved && self.settled.count() < self.offered && Instant::now() < deadline {
            thread::sleep(TICK);
        }
        self.save();
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Tells those that were not there at the last look.
    fn look(&mut self, open: Vec<Socket>) {
        let is_first = self.seen.is_none();
        let seen = self.seen.take().unwrap_or_default();
        let unheld = std::mem::take(&mut self.unheld);
        // In the order of the kernel: IPv4 first.
        let mut told = HashSet::new();
        let asked: Vec<(Socket, bool, bool)> = open
            .iter()
            .filter(|socket| told.insert(**socket))
            .filter_map(|socket| {
                let again = [true, false]
                    .into_iter()
                    .find(|first| unheld.contains(&(*socket, *first)));
                match again {
                    Some(at_first) => Some((*socket, at_first, true)),
                    None => (!seen.contains(socket)).then_some((*socket, is_first, false)),
                }
            })
            .collect();
        self.seen = Some(told);
        if asked.is_empty() {
            return;
        }
        let holders = holders(asked.iter().map(|(socket, ..)| socket.inode).collect());
        let root = machine();
        let homes = homes_of(root);
        for (socket, at_first, is_again) in asked {
            let actor = match holders.get(&socket.inode) {
                Some(running) => {
                    let path = self.programs.path(running, root, &homes);
                    // A path too long to be told must not hide the port.
                    let exe = FilePath::new(path).unwrap_or_else(|_| self.unknown.clone());
                    Process {
                        pid: running.pid,
                        ppid: Some(running.parent),
                        uid: running.user,
                        exe,
                    }
                }
                // It may have just ended, or changed hands: the next look says.
                None if !is_again => {
                    self.unheld.insert((socket, at_first));
                    continue;
                }
                None => Process {
                    pid: 0,
                    ppid: None,
                    uid: socket.user,
                    exe: self.unknown.clone(),
                },
            };
            if !self.tell(&socket, actor, at_first) {
                return;
            }
        }
    }

    /// Puts an event in the queue, waiting for room; returns `false` if the source stopped first.
    fn tell(&mut self, socket: &Socket, actor: Process, at_first: bool) -> bool {
        let place = Place::of(actor.exe.as_ref(), socket);
        let is_known = self.known.has(&place);
        let now = Instant::now();
        self.told
            .retain(|_, last| now.duration_since(*last) < QUIET);
        if is_known && self.told.contains_key(&place) {
            return true;
        }
        let action = if at_first { &self.found } else { &self.listen };
        let event = Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: self.source.clone(),
            action: action.clone(),
            body: Body::Act {
                actor,
                target: Target::Port(PortTarget {
                    protocol: socket.protocol,
                    address: socket.on.ip(),
                    number: socket.on.port(),
                    // It may have waited there for years.
                    is_new: !is_known && !(self.is_first_run && at_first),
                }),
            },
            container: None,
            caused_by: None,
        };
        loop {
            if self.stopping() {
                return false;
            }
            match self.sender.offer(&event, &self.settled) {
                Offer::Queued => {
                    self.offered += 1;
                    break;
                }
                Offer::Full => thread::sleep(TICK),
                // The client stopped, or an event that cannot be encoded: it was reported.
                Offer::Refused => return true,
            }
        }
        self.told.insert(place.clone(), now);
        if !is_known {
            self.known.learn(place);
            self.unsaved = true;
        }
        true
    }

    fn wait(&mut self, duration: Duration) {
        let deadline = Instant::now() + duration;
        while !self.stopping() {
            self.save();
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            thread::sleep(left.min(TICK));
        }
    }

    /// Writes what is known, if it changed and `tw-core` has every event told.
    fn save(&mut self) {
        // Before the first look, nothing is known of this machine.
        if !self.unsaved || self.seen.is_none() || self.settled.count() < self.offered {
            return;
        }
        match self.known.save(&self.store) {
            Ok(()) => {
                self.unsaved = false;
                self.save_failed = false;
            }
            Err(error) => {
                if !self.save_failed {
                    tracing::error!(%error, "cannot write which programs wait on a port");
                }
                self.save_failed = true;
            }
        }
    }
}

/// Every socket that waits for others, but those of programs that only ask questions.
fn read(net: &Path) -> io::Result<Vec<Socket>> {
    let mut open = Vec::new();
    for (name, protocol) in [
        ("tcp", Protocol::Tcp),
        ("tcp6", Protocol::Tcp),
        ("udp", Protocol::Udp),
        ("udp6", Protocol::Udp),
    ] {
        let text = match fs::read_to_string(net.join(name)) {
            Ok(text) => text,
            // IPv6 is off.
            Err(error) if error.kind() == io::ErrorKind::NotFound && name.ends_with('6') => {
                continue;
            }
            Err(error) => return Err(error),
        };
        open.extend(sockets::waiting(&text, protocol).filter(|socket| {
            socket.protocol == Protocol::Tcp || !known::is_picked(socket.on.port())
        }));
    }
    Ok(open)
}

/// The first process that holds each socket, by the number of the socket.
fn holders(mut wanted: HashSet<u64>) -> HashMap<u64, Running> {
    let mut holders = HashMap::new();
    let entries = fs::read_dir("/proc").into_iter().flatten().flatten();
    let mut pids: Vec<u32> = entries
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .collect();
    // Shared with a child: the first process is the one that opened it.
    pids.sort_unstable();
    for pid in pids {
        if wanted.is_empty() {
            break;
        }
        // It may be gone by now.
        let files = fs::read_dir(format!("/proc/{pid}/fd"))
            .into_iter()
            .flatten();
        for file in files.flatten() {
            let link = fs::read_link(file.path()).ok();
            let number = link.and_then(|link| sockets::number(link.to_str()?));
            let Some(inode) = number.filter(|inode| wanted.contains(inode)) else {
                continue;
            };
            if let Some(running) = Running::of(pid) {
                wanted.remove(&inode);
                holders.insert(inode, running);
            }
        }
    }
    holders
}
