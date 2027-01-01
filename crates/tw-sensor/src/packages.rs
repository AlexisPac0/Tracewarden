//! The packages of npm and of Python as they are installed (TW-SUP-001 and TW-SUP-004, ADR 0070), for `tw-core` to judge.
//!
//! An installer writes, for each package, a file that says what it is. Once this file is there, it is sent as it is, with the scripts that it names. The public list of
//! malicious packages is sent too, if someone of this machine downloaded it: `tw-core` cannot read homes. Nothing is read here of what is in them, but for one
//! question, as most packages have nothing to say: whether a word is there.
//!
//! Who writes files is known by the sources that watch the homes: they only give a name here, and never wait.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use tw_os::packages::{self, Arrival, BUILD, MANIFEST};
use tw_os::skills;
use tw_schema::{Body, FilePath, FileTarget, LogRecord, Process, Target};

use crate::client::EventSender;
use crate::pieces::{Pieces, parts};
use crate::skills::start_of;

/// The `source` of every event of this module.
pub const SOURCE: &str = "packages";

/// Where a person has the public list, in their home: where `tracewarden packages --update` puts it.
const LIST: &str = if cfg!(windows) {
    r"AppData\Local\Tracewarden\malicious-packages.txt"
} else {
    ".local/share/tracewarden/malicious-packages.txt"
};

/// Most packages that wait. An installation can have a few thousand.
const MOST_WAITING: usize = 8192;

/// How long after its file was written a package is looked at: what it runs is written after, or just before.
const DELAY: Duration = Duration::from_millis(700);

/// How often one looks for a new list.
const LISTS_EVERY: Duration = Duration::from_secs(60);

/// Longest wait before looking at whether to stop.
const TICK: Duration = Duration::from_millis(250);

/// Largest file that says what a package is, and most of a script.
const MOST_OF_A_MANIFEST: usize = 1024 * 1024;
const MOST_OF_A_SCRIPT: usize = 1024 * 1024;

/// Most scripts of a package, most folders deep, and most names looked at to find them.
const MOST_SCRIPTS: usize = 8;
const DEEPEST: usize = 3;
const MOST_NAMES: usize = 2000;

/// What the other sources say.
#[derive(Debug)]
struct Heard {
    path: PathBuf,
    actor: Process,
    script: Option<FilePath>,
}

/// Given to the sources that see what is written.
#[derive(Debug, Clone)]
pub struct Teller(SyncSender<Heard>);

impl Teller {
    /// Whether the file at `path` says that a package arrived.
    pub(crate) fn wants(path: &Path) -> bool {
        // Asked for each file that is written.
        let name = path.file_name().and_then(|name| name.to_str());
        let may_be = name
            .is_some_and(|name| name == MANIFEST || name == "METADATA" || name.ends_with(".pth"));
        may_be && Arrival::of(&path.to_string_lossy()).is_some()
    }

    /// The file at `path` was written by `actor`, which runs `script`.
    pub(crate) fn arrives(&self, path: PathBuf, actor: Process, script: Option<FilePath>) {
        // One that does not fit is not looked at: what it does is seen by the other sources.
        let _ = self.0.try_send(Heard {
            path,
            actor,
            script,
        });
    }
}

/// The running source. Stop it with [`Packages::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct Packages {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    teller: Teller,
}

impl Packages {
    /// Starts looking, from a new thread. `homes` are those of this machine, each with the number of its owner.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(homes: Vec<(PathBuf, u32)>, sender: EventSender) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let (tell, heard) = sync_channel(MOST_WAITING);
        let mut looker = Looker::new(homes, sender)?;
        let stopping = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("tw-sensor-packages".to_owned())
            .spawn(move || looker.run(&heard, &stopping))?;
        Ok(Self {
            stop,
            thread: Some(thread),
            teller: Teller(tell),
        })
    }

    /// For the sources that see what is written.
    #[must_use]
    pub fn teller(&self) -> Teller {
        self.teller.clone()
    }

    /// Stops looking. Call it before the client stops.
    pub fn stop(mut self) {
        self.shut_down();
    }

    fn shut_down(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                tracing::error!("the packages thread panicked");
            }
        }
    }
}

impl Drop for Packages {
    fn drop(&mut self) {
        self.shut_down();
    }
}

/// How a list was: its size, and when it was written.
type Stamp = (u64, Option<SystemTime>);

struct Looker {
    pieces: Pieces,
    sender: EventSender,
    homes: Vec<(PathBuf, u32)>,
    unknown: FilePath,
    waiting: VecDeque<(Instant, Heard)>,
    /// The lists that `tw-core` has.
    lists: BTreeMap<PathBuf, Stamp>,
    /// How many times `tw-core` was reached when they were sent.
    connects: u64,
    next_look: Option<Instant>,
}

impl Looker {
    fn new(homes: Vec<(PathBuf, u32)>, sender: EventSender) -> io::Result<Self> {
        Ok(Self {
            pieces: Pieces::new(SOURCE, sender.clone())?,
            sender,
            homes,
            unknown: FilePath::new("unknown").map_err(io::Error::other)?,
            waiting: VecDeque::new(),
            lists: BTreeMap::new(),
            connects: 0,
            next_look: None,
        })
    }

    fn run(&mut self, heard: &Receiver<Heard>, stop: &AtomicBool) {
        while !stop.load(Ordering::SeqCst) {
            match heard.recv_timeout(TICK) {
                Ok(one) => {
                    let now = Instant::now();
                    self.hear(one, now);
                    for one in heard.try_iter().take(MOST_WAITING) {
                        self.hear(one, now);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                // We hold one end ourselves: this is the end.
                Err(RecvTimeoutError::Disconnected) => return,
            }
            self.look_for_lists(Instant::now(), stop);
            while let Some(heard) = self.next(Instant::now()) {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                self.look(&heard, stop);
            }
        }
    }

    fn hear(&mut self, heard: Heard, now: Instant) {
        // Some write it twice.
        let is_known = self
            .waiting
            .iter()
            .rev()
            .take(16)
            .any(|(_, other)| other.path == heard.path);
        if is_known {
            return;
        }
        if self.waiting.len() >= MOST_WAITING {
            tracing::warn!("packages are installed faster than they can be looked at: one was not");
            return;
        }
        self.waiting.push_back((now + DELAY, heard));
    }

    /// The first that is due. They are in the order in which they came.
    fn next(&mut self, now: Instant) -> Option<Heard> {
        let is_due = self.waiting.front().is_some_and(|(due, _)| *due <= now);
        is_due
            .then(|| self.waiting.pop_front())
            .flatten()
            .map(|(_, heard)| heard)
    }

    /// Sends the lists that `tw-core` does not have.
    fn look_for_lists(&mut self, now: Instant, stop: &AtomicBool) {
        let connects = self.sender.connects();
        if connects == 0 || connects == self.connects && self.next_look.is_some_and(|at| now < at) {
            return;
        }
        if connects != self.connects {
            self.connects = connects;
            self.lists.clear();
        }
        self.next_look = Some(now + LISTS_EVERY);
        for (home, uid) in self.homes.clone() {
            let path = home.join(LIST);
            let stamp = std::fs::symlink_metadata(&path)
                .ok()
                .filter(std::fs::Metadata::is_file)
                .map(|meta| (meta.len(), meta.modified().ok()));
            if self.lists.get(&path) == stamp.as_ref() {
                continue;
            }
            let text = match &stamp {
                Some((length, _)) if *length <= packages::MOST_BYTES => {
                    start_of(&path, usize::try_from(*length).unwrap_or(0)).unwrap_or_default()
                }
                // Removed, or too large to be one.
                _ => Vec::new(),
            };
            let owner = Process {
                pid: 0,
                ppid: None,
                uid,
                exe: self.unknown.clone(),
            };
            let name = packages_name(&path);
            if self.send("list", &path, owner, None, &[(name, text)], stop) {
                match stamp {
                    Some(stamp) => self.lists.insert(path, stamp),
                    None => self.lists.remove(&path),
                };
            }
        }
    }

    fn look(&mut self, heard: &Heard, stop: &AtomicBool) {
        let path = &heard.path;
        let files = match Arrival::of(&path.to_string_lossy()) {
            Some(Arrival::Npm(_)) => {
                let Some(manifest) = start_of(path, MOST_OF_A_MANIFEST) else {
                    return;
                };
                let scripts = path.parent().map(|folder| scripts(folder, &manifest));
                let scripts = scripts.unwrap_or_default();
                // Nothing to compare it with, and nothing that runs.
                if self.lists.is_empty() && scripts.is_empty() && !packages::may_run(&manifest) {
                    return;
                }
                let mut files = vec![(MANIFEST.to_owned(), manifest)];
                files.extend(scripts);
                files
            }
            // Its folder says it all.
            Some(Arrival::Python(..)) if self.lists.is_empty() => return,
            Some(Arrival::Python(..)) => Vec::new(),
            Some(Arrival::Startup(_)) => match start_of(path, MOST_OF_A_SCRIPT) {
                Some(text) => vec![(packages_name(path), text)],
                None => return,
            },
            None => return,
        };
        let (actor, script) = (heard.actor.clone(), heard.script.clone());
        if !self.send("install", path, actor, script, &files, stop) {
            tracing::warn!("a package could not be sent to tw-core: it is NOT LOOKED AT");
        }
    }

    /// Sends the files of a package, or a list; whether all of it is in the queue.
    fn send(
        &mut self,
        action: &str,
        path: &Path,
        actor: Process,
        script: Option<FilePath>,
        files: &[(String, Vec<u8>)],
        stop: &AtomicBool,
    ) -> bool {
        let Ok(path) = FilePath::new(path.to_string_lossy()) else {
            return false;
        };
        let log = |bytes: &[u8]| Body::Log(LogRecord::truncating(bytes).read_from(path.clone()));
        let about = Body::Act {
            actor,
            target: Target::File(FileTarget {
                path: path.clone(),
                secret: None,
                scrambled: false,
                script,
                assistant: None,
            }),
        };
        self.pieces.send(action, about, stop)
            && files.iter().all(|(name, text)| {
                self.pieces.send("file", log(name.as_bytes()), stop)
                    && parts(text).all(|part| self.pieces.send("more", log(part), stop))
            })
            && self.pieces.send("end", log(b"end"), stop)
    }
}

fn packages_name(path: &Path) -> String {
    let name = path.file_name().unwrap_or_default();
    name.to_string_lossy().into_owned()
}

/// The scripts of the package in `folder` that may run when it is installed: those that `manifest` or `binding.gyp` names, if one of these two can run something.
fn scripts(folder: &Path, manifest: &[u8]) -> Vec<(String, Vec<u8>)> {
    let build = start_of(&folder.join(BUILD), MOST_OF_A_MANIFEST);
    if build.is_none() && !packages::may_run(manifest) {
        return Vec::new();
    }
    let is_named = |name: &str| {
        packages::names(manifest, name)
            || build
                .as_ref()
                .is_some_and(|build| packages::names(build, name))
    };
    let mut found = Vec::new();
    let mut folders = VecDeque::from([(folder.to_owned(), String::new(), 0)]);
    let mut seen = 0;
    while let Some((folder, before, depth)) = folders.pop_front() {
        for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            seen += 1;
            if seen > MOST_NAMES || found.len() >= MOST_SCRIPTS {
                break;
            }
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let name = format!("{before}{}", entry.file_name().to_string_lossy());
            if kind.is_dir() && depth < DEEPEST && entry.file_name() != "node_modules" {
                folders.push_back((entry.path(), format!("{name}/"), depth + 1));
            } else if kind.is_file() && skills::worth(&name) == skills::MOST && is_named(&name) {
                found.extend(start_of(&entry.path(), MOST_OF_A_SCRIPT).map(|text| (name, text)));
            }
        }
    }
    found.extend(build.map(|build| (BUILD.to_owned(), build)));
    found
}

#[cfg(test)]
mod tests;
