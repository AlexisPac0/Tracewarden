//! The ports of Linux: the list of the kernel, read every 2 seconds.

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
use tw_schema::{FilePath, Process, Protocol};

use super::{Teller, UNKNOWN, known};
use crate::client::EventSender;
use crate::store::Store;

/// Longest sleep between two checks for [`Ports::stop`].
const TICK: Duration = Duration::from_millis(50);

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
        let watcher = Watcher {
            unknown: FilePath::new(UNKNOWN).map_err(io::Error::other)?,
            config,
            teller: Teller::new(store, sender, Arc::clone(&stop))?,
            stop: Arc::clone(&stop),
            seen: None,
            unheld: HashSet::new(),
            programs: Programs::default(),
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
    teller: Teller,
    unknown: FilePath,
    stop: Arc<AtomicBool>,
    /// Those of the last look. `None` before the first.
    seen: Option<HashSet<Socket>>,
    /// Those of them that nobody held, with whether they were there at the first look.
    unheld: HashSet<(Socket, bool)>,
    programs: Programs,
    /// Whether the last look failed, so the failure is reported once.
    read_failed: bool,
}

impl Watcher {
    fn run(mut self) {
        while !self.stopping() {
            match read(&self.config.net) {
                Ok(open) => {
                    self.read_failed = false;
                    self.look(open);
                    self.teller.first_look_is_over();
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
        self.teller.finish();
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
            if !self
                .teller
                .tell(socket.protocol, socket.on, actor, at_first)
            {
                return;
            }
        }
    }

    fn wait(&mut self, duration: Duration) {
        let deadline = Instant::now() + duration;
        while !self.stopping() {
            self.teller.save();
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            thread::sleep(left.min(TICK));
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
