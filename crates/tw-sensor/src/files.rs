//! The files source: tells when a file that matters is not as it was (TW-FIL-001, ADR 0017).
//!
//! It looks at each file of a fixed list every few seconds, and compares it with what it was the
//! last time. What a file holds is hashed, never read for its meaning and never sent.
//!
//! - **What it knew is kept on disk**, once `tw-core` has the changes. A change made while the
//!   sensor was stopped is seen when it starts.
//! - **The first run is silent**: it records what is there. So is the first look at a file that a
//!   new version adds to the list, or that could not be read until then.
//! - **Not seeing is not absence.** A folder that cannot be read, or a home that is not mounted, says
//!   nothing about the files in it: they are not told as deleted.
//!
//! It runs as root and enters users' folders, where anything may have been planted. There, no link
//! is followed and no other file system is entered (see `files/look.rs`).

mod known;
mod list;
mod look;

use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tw_schema::{
    Action, Body, Change, Event, EventId, FileChange, FilePath, Hostname, Source, Timestamp,
};

use crate::client::{EventSender, Offer, Settled};
use crate::store::Store;
use known::{Known, Seen};
use list::Scan;

/// The `source` of every event of this module. Not `tw-sensor.…`, which rules never see: those are
/// about the sensor itself.
pub const SOURCE: &str = "scan.files";

/// Longest sleep between two checks for [`Files::stop`].
const TICK: Duration = Duration::from_millis(50);

/// How long a stop waits for `tw-core` to have the last changes.
const STOP_GRACE: Duration = Duration::from_millis(500);

/// How long a stop waits for the thread in all.
const STOP_DEADLINE: Duration = Duration::from_secs(5);

/// After how long without a look the source counts as stalled: a file system that does not answer
/// can hold it for ever.
const STALLED_AFTER: Duration = Duration::from_secs(300);

/// Settings of [`Files`]. Start from [`FilesConfig::default`] and change what you need.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FilesConfig {
    /// Where the files are: `/`, or a folder that looks like it in tests.
    pub root: PathBuf,
    /// Time between two looks (default 10 s).
    pub interval: Duration,
}

impl Default for FilesConfig {
    fn default() -> Self {
        Self {
            root: PathBuf::from("/"),
            interval: Duration::from_secs(10),
        }
    }
}

/// The running source. Stop it with [`Files::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct Files {
    stop: Arc<AtomicBool>,
    alive: Alive,
    thread: Option<JoinHandle<()>>,
}

impl Files {
    /// Starts looking from a new thread.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(config: FilesConfig, store: Store, sender: EventSender) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let alive = Alive::new();
        let watcher = Watcher {
            host: crate::host::this_host().map_err(io::Error::other)?,
            source: Source::new(SOURCE).map_err(io::Error::other)?,
            known: known::load(&store),
            config,
            store,
            sender,
            stop: Arc::clone(&stop),
            alive: alive.clone(),
            settled: Settled::default(),
            offered: 0,
            unsaved: false,
            save_failed: false,
            told_unreadable: 0,
        };
        let thread = thread::Builder::new()
            .name("tw-sensor-files".to_owned())
            .spawn(move || watcher.run())?;
        Ok(Self {
            stop,
            alive,
            thread: Some(thread),
        })
    }

    /// Whether the last look began long ago and has not ended: files are not watched any more.
    #[must_use]
    pub fn is_stalled(&self) -> bool {
        self.alive.silence() > STALLED_AFTER
    }

    /// Stops looking, and waits a moment for `tw-core` to have the last changes. Call it before
    /// the client stops.
    pub fn stop(mut self) {
        self.shut_down();
    }

    fn shut_down(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            // A file system that does not answer must not hold the whole sensor.
            let deadline = Instant::now() + STOP_DEADLINE;
            while !thread.is_finished() {
                if Instant::now() >= deadline {
                    tracing::warn!("a file does not answer: left behind");
                    return;
                }
                thread::sleep(Duration::from_millis(5));
            }
            if thread.join().is_err() {
                tracing::error!("the files thread panicked");
            }
        }
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        self.shut_down();
    }
}

/// When the thread last showed that it was not stuck.
#[derive(Debug, Clone)]
struct Alive {
    start: Instant,
    /// Milliseconds after `start`.
    last: Arc<AtomicU64>,
}

impl Alive {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            last: Arc::default(),
        }
    }

    fn mark(&self) {
        let now = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last.store(now, Ordering::SeqCst);
    }

    fn silence(&self) -> Duration {
        let last = Duration::from_millis(self.last.load(Ordering::SeqCst));
        self.start.elapsed().saturating_sub(last)
    }
}

struct Watcher {
    config: FilesConfig,
    store: Store,
    sender: EventSender,
    host: Hostname,
    source: Source,
    stop: Arc<AtomicBool>,
    alive: Alive,
    /// What each file was. `None` before the first look of the first run.
    known: Option<Known>,
    settled: Settled,
    /// How many changes were put in the queue.
    offered: u64,
    /// Whether `known` is not on disk as it is here.
    unsaved: bool,
    /// Whether the last write failed, so the failure is reported once.
    save_failed: bool,
    /// How many places that cannot be read were reported.
    told_unreadable: usize,
}

impl Watcher {
    fn run(mut self) {
        while !self.stopping() {
            self.look();
            self.wait(self.config.interval);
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

    /// Looks at every file once, and tells what changed.
    fn look(&mut self) {
        let first_run = self.known.is_none();
        let mut known = self.known.take().unwrap_or_default();
        let scan = list::scan(&self.config.root, &known);
        self.report_unreadable(&scan);
        if first_run {
            tracing::info!(
                files = scan.found.len(),
                "first run: files recorded as they are, changes are told from now on"
            );
        }

        for (path, found) in &scan.found {
            let before = known.files.get(path);
            if before.is_some_and(|before| before.stamp == found.seen.stamp) {
                continue;
            }
            let after = found.seen.state;
            let change = match before {
                // It may have been there for years.
                None if first_run || known.is_new_to(path, found.list) => None,
                None => Some(Change::Created { after }),
                Some(before) => Some(Change::Modified {
                    before: before.state,
                    after,
                })
                // The times of a folder move with what is in it.
                .filter(|change| change.action() != "rewrite" || found.seen.is_content()),
            };
            if let Some(change) = change {
                if !self.tell(path, change) {
                    // What is not told is not known either.
                    self.known = Some(known);
                    return;
                }
            }
            known.files.insert(path.clone(), found.seen);
            self.unsaved = true;
        }

        let gone: Vec<(String, Seen)> = known
            .files
            .iter()
            .filter(|(path, _)| !scan.found.contains_key(*path) && !scan.is_hidden(path))
            .map(|(path, seen)| (path.clone(), *seen))
            .collect();
        for (path, seen) in gone {
            if !self.tell(&path, Change::Deleted { before: seen.state }) {
                self.known = Some(known);
                return;
            }
            known.files.remove(&path);
            self.unsaved = true;
        }

        self.unsaved |= known.update(&scan);
        self.known = Some(known);
    }

    /// Puts a change in the queue, waiting for room; returns `false` if the source stopped first.
    fn tell(&mut self, path: &str, change: Change) -> bool {
        let (Ok(path), Ok(action)) = (FilePath::new(path), Action::new(change.action())) else {
            tracing::warn!("a file changed whose path cannot be told: it is too long");
            return true;
        };
        let event = Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: self.source.clone(),
            action,
            body: Body::FileChange(FileChange { path, change }),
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
                    return true;
                }
                Offer::Full => {}
                // The client stopped, or an event that cannot be encoded: it was reported.
                Offer::Refused => return true,
            }
            self.alive.mark();
            thread::sleep(TICK);
        }
    }

    fn wait(&mut self, duration: Duration) {
        let deadline = Instant::now() + duration;
        while !self.stopping() {
            self.alive.mark();
            self.save();
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            thread::sleep(left.min(TICK));
        }
    }

    /// Writes what is known, if it changed and `tw-core` has every change told.
    fn save(&mut self) {
        if !self.unsaved || self.settled.count() < self.offered {
            return;
        }
        let Some(known) = &self.known else {
            return;
        };
        match known::save(&self.store, known) {
            Ok(()) => {
                self.unsaved = false;
                self.save_failed = false;
            }
            Err(error) => {
                if !self.save_failed {
                    tracing::error!(%error, "cannot write what the watched files are");
                }
                self.save_failed = true;
            }
        }
    }

    /// Says once what cannot be looked at: those files are not watched.
    fn report_unreadable(&mut self, scan: &Scan) {
        /// Enough to understand what is wrong.
        const MOST: usize = 10;
        for (path, reason) in scan.hidden.iter().skip(self.told_unreadable) {
            if self.told_unreadable >= MOST {
                return;
            }
            self.told_unreadable += 1;
            tracing::warn!(path = %path.escape_debug(), reason, "cannot look at this, not watched");
        }
    }
}
