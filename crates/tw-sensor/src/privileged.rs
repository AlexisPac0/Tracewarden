//! The source that finds new programs with more rights than whoever starts them (TW-EXE-010, ADR 0025).
//!
//! Every 30 seconds it looks where they usually are and where anyone can write; every 4 hours, at the whole disk, with pauses.
//!
//! - **What it knew is kept on disk**, once `tw-core` has the events.
//! - **The first time through is silent**: what is there is known.
//! - **Not seeing is not absence**: a disk that is not plugged is not forgotten.
//! - **A copy of a known one is known**: it gives nothing that was not there.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tw_program::disk::{Entry, FileStat, Mounts, Walk};
use tw_program::{homes_of, machine};
use tw_schema::alert::Sha256;
use tw_schema::{
    Action, Body, Change, Event, EventId, FileChange, FileKind, FileMode, FilePath, FileState,
    Hostname, Privilege, Source, Timestamp,
};

use crate::client::{EventSender, Offer, Settled};
use crate::files::look::hash_all;
use crate::store::Store;

/// The `source` of every event of this module.
pub const SOURCE: &str = "scan.privileged";

/// Where such programs are, and where anyone can write, with how many levels to go down.
const USUAL: &[(&str, usize)] = &[
    ("/usr/bin", 0),
    ("/usr/sbin", 0),
    ("/usr/libexec", 1),
    ("/usr/lib", 0),
    ("/usr/local/bin", 0),
    ("/usr/local/sbin", 0),
    ("/usr/local/lib", 0),
    ("/opt", 2),
    ("/etc", 0),
    ("/srv", 1),
    ("/var/lib", 0),
    ("/tmp", 2),
    ("/var/tmp", 2),
    ("/dev/shm", 2),
];

/// The same in each home: what is right there, and one level below.
const IN_HOMES: usize = 1;

/// The file in the state directory.
const FILE: &str = "privileged.json";

/// Most bytes read back.
const MAX_FILE: usize = 16 << 20;

/// Most programs remembered: a machine has about thirty.
const MAX_KNOWN: usize = 10_000;

/// Longest sleep between two checks for [`Privileged::stop`].
const TICK: Duration = Duration::from_millis(50);

/// How long a stop waits for `tw-core` to have the last events.
const STOP_GRACE: Duration = Duration::from_millis(500);

/// Settings of [`Privileged`]. Start from [`PrivilegedConfig::default`] and change what you need.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PrivilegedConfig {
    /// Where the files are: the root of this machine, or a folder that looks like one in tests.
    pub root: PathBuf,
    /// The list of its file systems (default `/proc/1/mountinfo`).
    pub mounts: PathBuf,
    /// Time between two looks at the usual folders (default 30 s).
    pub usual: Duration,
    /// Time between two looks at everything (default 4 h).
    pub all: Duration,
    /// Time before the first look at everything, unless nothing is known yet (default 2 min).
    pub settle: Duration,
    /// How long it rests after each 500 files (default 10 ms).
    pub pause: Duration,
    /// The first account of a person (default 1000): a program that runs as one of those is not told.
    pub first_person: u32,
}

impl Default for PrivilegedConfig {
    fn default() -> Self {
        Self {
            root: machine().to_owned(),
            mounts: PathBuf::from("/proc/1/mountinfo"),
            usual: Duration::from_secs(30),
            all: Duration::from_secs(4 * 3600),
            settle: Duration::from_secs(120),
            pause: Duration::from_millis(10),
            first_person: 1000,
        }
    }
}

/// The running source. Stop it with [`Privileged::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct Privileged {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Privileged {
    /// Starts looking from a new thread.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(config: PrivilegedConfig, store: Store, sender: EventSender) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let watcher = Watcher {
            host: crate::host::this_host().map_err(io::Error::other)?,
            source: Source::new(SOURCE).map_err(io::Error::other)?,
            known: load(&store),
            config,
            store,
            sender,
            stop: Arc::clone(&stop),
            settled: Settled::default(),
            offered: 0,
            unsaved: false,
            save_failed: false,
            read_failed: false,
        };
        let thread = thread::Builder::new()
            .name("tw-sensor-privileged".to_owned())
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
            crate::thread::join_soon(thread, "privileged");
        }
    }
}

impl Drop for Privileged {
    fn drop(&mut self) {
        self.shut_down();
    }
}

/// A program that has more rights than whoever starts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Found {
    state: FileState,
    privilege: Privilege,
}

impl Found {
    fn of(entry: &Entry<'_>, stat: &FileStat, privilege: Privilege) -> Self {
        let hash =
            |entry: &Entry<'_>| -> io::Result<Option<Sha256>> { hash_all(entry.open(stat)?) };
        let state = FileState {
            kind: FileKind::File,
            // Unreadable is not harmless: it is told without its hash.
            sha256: hash(entry).unwrap_or_default(),
            size: u64::try_from(stat.st_size).unwrap_or(0),
            mode: FileMode::new(stat.st_mode),
            uid: stat.st_uid,
            gid: stat.st_gid,
        };
        Self { state, privilege }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
enum Format {
    #[serde(rename = "tw.privileged/1")]
    V1,
}

/// The programs seen, by path.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Known {
    format: Format,
    programs: BTreeMap<String, Kept>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    found: Found,
    /// Whether it was told as new. Copies of such a one are new too: an intruder can leave several.
    told: bool,
}

/// What the last run knew; `None` if it never went through everything. A damaged file is reported, and the run is
/// then like the first one.
fn load(store: &Store) -> Option<Known> {
    let read = store.read(FILE, MAX_FILE).and_then(|bytes| {
        let parse = |bytes: Vec<u8>| serde_json::from_slice(&bytes).map_err(io::Error::other);
        bytes.map(parse).transpose()
    });
    read.unwrap_or_else(|error| {
        tracing::error!(
            path = %store.path(FILE).display(), %error,
            "cannot read the programs with more rights seen before: those there now are taken as known"
        );
        None
    })
}

struct Watcher {
    config: PrivilegedConfig,
    store: Store,
    sender: EventSender,
    host: Hostname,
    source: Source,
    stop: Arc<AtomicBool>,
    /// `None` until everything was gone through once.
    known: Option<Known>,
    settled: Settled,
    /// How many events were put in the queue.
    offered: u64,
    /// Whether `known` is not on disk as it is here.
    unsaved: bool,
    /// Whether the last write failed, so the failure is reported once.
    save_failed: bool,
    /// The same for the list of file systems.
    read_failed: bool,
}

/// What to go through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Extent {
    Usual,
    All,
}

impl Watcher {
    fn run(mut self) {
        let settle = if self.known.is_none() {
            Duration::ZERO
        } else {
            self.config.settle
        };
        let mut next_all = Instant::now() + settle;
        while !self.stopping() {
            let extent = if Instant::now() >= next_all {
                Extent::All
            } else {
                Extent::Usual
            };
            let start = Instant::now();
            if let Some((found, looked_at)) = self.walk(extent) {
                if extent == Extent::All {
                    tracing::info!(
                        files = looked_at,
                        programs = found.len(),
                        seconds = start.elapsed().as_secs(),
                        "went through the disk for programs with more rights"
                    );
                    next_all = Instant::now() + self.config.all;
                }
                self.compare(found, extent);
            }
            self.wait(self.config.usual);
        }
        // Whatever `tw-core` does not have by then is found again by the next run.
        let deadline = Instant::now() + STOP_GRACE;
        while self.unsaved && self.settled.count() < self.offered && Instant::now() < deadline {
            thread::sleep(TICK);
        }
        self.save();
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// What is there, and how many files were looked at; `None` if it was not gone through to the end.
    fn walk(&mut self, extent: Extent) -> Option<(BTreeMap<String, Found>, u64)> {
        let mounts = match fs::read(&self.config.mounts) {
            Ok(text) => Mounts::parse(&text),
            Err(error) => {
                if !self.read_failed {
                    tracing::error!(%error, "new programs with more rights are NOT WATCHED");
                }
                self.read_failed = true;
                return None;
            }
        };
        self.read_failed = false;
        let mut walk = Walk {
            root: &self.config.root,
            borders: mounts.borders(),
            stop: &self.stop,
            pause: match extent {
                Extent::Usual => Duration::ZERO,
                Extent::All => self.config.pause,
            },
            looked_at: 0,
        };
        let mut found = BTreeMap::new();
        let first_person = self.config.first_person;
        let mut look = |entry: &Entry<'_>| {
            let Some(stat) = entry.stat() else {
                return;
            };
            if let Some(privilege) = entry.privilege(&stat, first_person) {
                found.insert(entry.path(), Found::of(entry, &stat, privilege));
            }
        };
        match extent {
            Extent::All => {
                for folder in mounts.to_walk() {
                    walk.go(folder, None, &mut look);
                }
            }
            Extent::Usual => {
                let homes = homes_of(&self.config.root);
                let homes = homes.iter().map(|home| (home.as_str(), IN_HOMES));
                for (folder, depth) in USUAL.iter().copied().chain(homes) {
                    if mounts.count_at(Path::new(folder)) {
                        walk.go(Path::new(folder), Some(depth), &mut look);
                    }
                }
            }
        }
        let looked_at = walk.looked_at;
        (!self.stopping()).then_some((found, looked_at))
    }

    /// Tells what is new.
    fn compare(&mut self, found: BTreeMap<String, Found>, extent: Extent) {
        let Some(mut known) = self.known.take() else {
            // The usual folders are not the whole machine.
            if extent == Extent::All {
                self.known = Some(Known {
                    format: Format::V1,
                    programs: found
                        .into_iter()
                        .map(|(path, found)| (path, Kept { found, told: false }))
                        .collect(),
                });
                self.unsaved = true;
            }
            return;
        };
        for (path, now) in &found {
            let before = known.programs.get(path);
            if before.is_some_and(|before| before.found == *now) {
                continue;
            }
            let change = match before {
                Some(before) if has_same_rights(&before.found, now) => Some(Change::Modified {
                    before: before.found.state,
                    after: now.state,
                }),
                _ if known
                    .programs
                    .values()
                    .any(|other| !other.told && is_copy(&other.found, now)) =>
                {
                    None
                }
                _ => Some(Change::Created { after: now.state }),
            };
            let told = match change {
                Some(Change::Created { .. }) => true,
                Some(_) => before.is_some_and(|before| before.told),
                None => false,
            };
            if let Some(change) = change {
                if !self.tell(path, change, now) {
                    // What is not told is not known either.
                    self.known = Some(known);
                    return;
                }
            }
            if known.programs.len() < MAX_KNOWN || known.programs.contains_key(path) {
                known
                    .programs
                    .insert(path.clone(), Kept { found: *now, told });
            }
            self.unsaved = true;
        }
        if extent == Extent::All {
            let before = known.programs.len();
            let root = &self.config.root;
            known
                .programs
                .retain(|path, before| found.contains_key(path) || !is_gone(root, path, before));
            self.unsaved |= known.programs.len() != before;
        }
        self.known = Some(known);
    }

    /// Puts an event in the queue, waiting for room; returns `false` if the source stopped first.
    fn tell(&mut self, path: &str, change: Change, now: &Found) -> bool {
        let (Ok(path), Ok(action)) = (told_path(path), Action::new(change.action())) else {
            tracing::error!("a program with more rights has a path that cannot be told");
            return true;
        };
        let event = Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: self.source.clone(),
            action,
            body: Body::FileChange(FileChange {
                path,
                change,
                privilege: Some(now.privilege),
            }),
            container: None,
            caused_by: None,
            seals: Vec::new(),
        };
        loop {
            if self.stopping() {
                return false;
            }
            match self.sender.offer(&event, &self.settled) {
                Offer::Queued => {
                    self.offered += 1;
                    return true;
                }
                Offer::Full => thread::sleep(TICK),
                // The client stopped, or an event that cannot be encoded: it was reported.
                Offer::Refused => return true,
            }
        }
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
        if !self.unsaved || self.settled.count() < self.offered {
            return;
        }
        let Some(known) = &self.known else {
            return;
        };
        let written = serde_json::to_vec(known).map_err(io::Error::other);
        match written.and_then(|bytes| self.store.replace(FILE, &bytes)) {
            Ok(()) => {
                self.unsaved = false;
                self.save_failed = false;
            }
            Err(error) => {
                if !self.save_failed {
                    tracing::error!(%error, "cannot write which programs have more rights");
                }
                self.save_failed = true;
            }
        }
    }
}

/// Whether only the content is another one.
fn has_same_rights(one: &Found, other: &Found) -> bool {
    let rights = |found: &Found| {
        let state = &found.state;
        (found.privilege, state.mode, state.uid, state.gid)
    };
    rights(one) == rights(other)
}

/// Whether both give the same: the same content, known, with the same rights.
fn is_copy(one: &Found, other: &Found) -> bool {
    has_same_rights(one, other)
        && one.state.sha256.is_some()
        && one.state.sha256 == other.state.sha256
}

/// Whether `path` lost its rights or was removed. Not when it is only out of sight: with the disk it is on, or in a folder
/// that was closed or could not be read.
fn is_gone(root: &Path, path: &str, before: &Kept) -> bool {
    let path = root.join(path.trim_start_matches('/'));
    match fs::symlink_metadata(&path) {
        Ok(meta) => before.found.privilege == Privilege::Capabilities || meta.mode() & 0o6000 == 0,
        Err(_) => path.parent().is_some_and(Path::is_dir),
    }
}

/// The path as an event takes it. The end of one that is too long: nobody hides by going deep.
fn told_path(path: &str) -> Result<FilePath, tw_schema::ValidationError> {
    if path.len() <= FilePath::MAX_LEN {
        return FilePath::new(path);
    }
    let mut from = path.len() - FilePath::MAX_LEN + '…'.len_utf8();
    while !path.is_char_boundary(from) {
        from += 1;
    }
    FilePath::new(format!("…{}", &path[from..]))
}
