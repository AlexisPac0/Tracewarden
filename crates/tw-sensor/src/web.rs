//! The web source: forwards what web servers add to their access logs (TW-SVC-001, ADR 0018).
//!
//! It looks every second at each log, and sends what is new in blocks of whole lines, with the path of
//! the log. It looks for the ends of lines and for nothing else: `tw-core` reads them.
//!
//! **Nothing is skipped in silence.** When the queue is full, the source waits: the log is a better
//! buffer than this process's memory. How far `tw-core` has each log is kept on disk, so what is written
//! while the sensor is stopped is sent when it starts. The first run starts at the end of each log.
//!
//! After a crash, the lines of the last second may be sent twice.

mod find;
mod places;
mod tail;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tw_schema::{Action, Body, Event, EventId, FilePath, Hostname, LogRecord, Source, Timestamp};

use crate::client::{EventSender, Offer, Settled};
use crate::store::Store;
use places::Places;
use tail::{FileId, Log};

/// The `source` of every event of this module.
pub const SOURCE: &str = "logs.web";

/// The `action` of every event of this module.
pub const ACTION: &str = "lines";

/// Most blocks handed to the queue and not settled yet: about 2 MiB, a quarter of what the queue holds,
/// so a busy site leaves room for the other sources.
const MAX_IN_FLIGHT: usize = 32;

/// Longest wait before looking again at the stop flag and the queue.
const TICK: Duration = Duration::from_millis(20);

/// Least time between two writes of the places.
const SAVE_INTERVAL: Duration = Duration::from_secs(1);

/// How long a stop waits for the queue to be written, so fewer lines are sent twice.
const STOP_GRACE: Duration = Duration::from_millis(500);

/// Settings of [`Web`]. Start from [`WebConfig::default`] and change what you need.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WebConfig {
    /// The folder every path is in (default `/`).
    pub root: PathBuf,
    /// Logs to read besides those found where web servers put them.
    pub logs: Vec<PathBuf>,
    /// Time between two looks at the logs (default 1 s).
    pub interval: Duration,
    /// Time between two searches for new logs (default 10 s).
    pub search_interval: Duration,
    /// How long a log that was renamed is still read after its last line (default 5 min): a web server
    /// writes to it until its last visitor of before is gone.
    pub linger: Duration,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            root: PathBuf::from("/"),
            logs: Vec::new(),
            interval: Duration::from_secs(1),
            search_interval: Duration::from_secs(10),
            linger: Duration::from_secs(300),
        }
    }
}

/// The running source. Stop it with [`Web::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct Web {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Web {
    /// Starts reading from a new thread, from where `store` says each log was left.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(config: WebConfig, store: Store, sender: EventSender) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let follower = Follower {
            host: crate::host::this_host().map_err(io::Error::other)?,
            source: Source::new(SOURCE).map_err(io::Error::other)?,
            action: Action::new(ACTION).map_err(io::Error::other)?,
            config,
            store,
            sender,
            stop: Arc::clone(&stop),
            logs: BTreeMap::new(),
            told_unreadable: BTreeSet::new(),
            settled: Settled::default(),
            in_flight: VecDeque::new(),
            left: 0,
            saved: None,
            last_save: None,
            save_failed: false,
        };
        let thread = thread::Builder::new()
            .name("tw-sensor-web".to_owned())
            .spawn(move || follower.run())?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    /// Stops reading, waits a moment for the blocks already queued, and writes how far each log was
    /// read. Call it before the client stops.
    pub fn stop(mut self) {
        self.shut_down();
    }

    fn shut_down(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            crate::thread::join_soon(thread, "web");
        }
    }
}

impl Drop for Web {
    fn drop(&mut self) {
        self.shut_down();
    }
}

/// A block in the queue: the log and the file it is from, and where it ends in it.
#[derive(Debug)]
struct Sent {
    log: String,
    file: FileId,
    end: u64,
}

struct Follower {
    config: WebConfig,
    store: Store,
    sender: EventSender,
    host: Hostname,
    source: Source,
    action: Action,
    stop: Arc<AtomicBool>,
    /// The logs read, by path without the root.
    logs: BTreeMap<String, Log>,
    /// The logs that cannot be read, reported once each.
    told_unreadable: BTreeSet<String>,
    settled: Settled,
    in_flight: VecDeque<Sent>,
    /// How many blocks left the queue, the last time it was asked.
    left: u64,
    /// What is on disk.
    saved: Option<Places>,
    last_save: Option<Instant>,
    /// Whether the last write failed, so the failure is reported once.
    save_failed: bool,
}

impl Follower {
    fn run(mut self) {
        self.saved = places::load(&self.store);
        self.search(true);
        let mut searched = Instant::now();
        while !self.stopping() {
            if searched.elapsed() >= self.config.search_interval {
                self.search(false);
                searched = Instant::now();
            }
            self.read();
            self.wait(self.config.interval);
        }
        let deadline = Instant::now() + STOP_GRACE;
        while !self.in_flight.is_empty() && Instant::now() < deadline {
            thread::sleep(TICK);
            self.note_settled();
        }
        self.note_settled();
        self.save();
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Looks for logs that are not read yet. At the start, one that was never read is read from its end,
    /// as it may be years long. Later, it is new, and read whole.
    fn search(&mut self, start: bool) {
        for path in find::logs(&self.config.root, &self.config.logs) {
            if self.logs.contains_key(&path) {
                continue;
            }
            let known = self.saved.as_ref().and_then(|saved| saved.logs.get(&path));
            let real = under(&self.config.root, &path);
            let opened = match known {
                Some(parts) if start => Log::resume(real, parts),
                _ => Log::open(real, start),
            };
            match opened {
                Ok(log) => {
                    tracing::info!(path = %path.escape_debug(), "reading this web log");
                    self.told_unreadable.remove(&path);
                    self.logs.insert(path, log);
                }
                Err(error) => {
                    if self.told_unreadable.insert(path.clone()) {
                        tracing::warn!(
                            path = %path.escape_debug(), %error,
                            "cannot read this web log"
                        );
                    }
                }
            }
        }
        if start && self.logs.is_empty() {
            tracing::info!("no web log found; looking again every few seconds");
        }
        // Written at once: a stop before the first line must leave no gap.
        self.save();
    }

    /// Sends what is new in every log. Each gives one block in turn, so none waits for a busy one.
    fn read(&mut self) {
        let linger = self.config.linger;
        let gone: Vec<String> = self
            .logs
            .iter_mut()
            .filter_map(|(path, log)| (!log.follow_renames(linger)).then(|| path.clone()))
            .collect();
        for path in gone {
            tracing::info!(path = %path.escape_debug(), "this web log is gone");
            self.logs.remove(&path);
            if let Some(saved) = &mut self.saved {
                // Written with the next change; until then, an old place does no harm.
                saved.logs.remove(&path);
            }
        }
        let paths: Vec<String> = self.logs.keys().cloned().collect();
        loop {
            let mut more = false;
            for path in &paths {
                let Some(block) = self.logs.get_mut(path).and_then(Log::next_block) else {
                    continue;
                };
                // A few lines are left for the next look, or one busy site would never let it end.
                more |= block.is_full();
                if !self.forward(path, block) {
                    return;
                }
            }
            if !more {
                return;
            }
        }
    }

    /// Puts a block in the queue, waiting for room; returns `false` if the source stopped first.
    fn forward(&mut self, log: &str, block: tail::Block) -> bool {
        let Ok(path) = FilePath::new(log) else {
            return true;
        };
        let event = Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: self.source.clone(),
            action: self.action.clone(),
            body: Body::Log(LogRecord::truncating(block.lines).read_from(path)),
            container: None,
            caused_by: None,
            seals: Vec::new(),
        };
        loop {
            if self.stopping() {
                return false;
            }
            if self.in_flight.len() < MAX_IN_FLIGHT {
                match self.sender.offer(&event, &self.settled) {
                    Offer::Queued => break,
                    Offer::Full => {}
                    // The client stopped, or an event that cannot be encoded: it was reported.
                    Offer::Refused => return true,
                }
            }
            thread::sleep(TICK);
            self.note_settled();
            self.save_from_time_to_time();
        }
        self.in_flight.push_back(Sent {
            log: log.to_owned(),
            file: block.file,
            end: block.end,
        });
        self.note_settled();
        self.save_from_time_to_time();
        true
    }

    fn note_settled(&mut self) {
        let left = self.settled.count();
        while self.left < left {
            self.left += 1;
            let Some(sent) = self.in_flight.pop_front() else {
                continue;
            };
            if let Some(log) = self.logs.get_mut(&sent.log) {
                log.settle(sent.file, sent.end);
            }
        }
    }

    fn save_from_time_to_time(&mut self) {
        if self
            .last_save
            .is_none_or(|last| last.elapsed() >= SAVE_INTERVAL)
        {
            self.save();
        }
    }

    /// Writes how far `tw-core` has each log, if it changed.
    fn save(&mut self) {
        let mut places = Places::default();
        // A log that cannot be read now, or not found yet, is still where it was left.
        if let Some(saved) = &self.saved {
            places.logs.clone_from(&saved.logs);
        }
        for (path, log) in &self.logs {
            places.logs.insert(path.clone(), log.places());
        }
        if self.saved.as_ref() == Some(&places) {
            return;
        }
        self.last_save = Some(Instant::now());
        match places::save(&self.store, &places) {
            Ok(()) => {
                self.saved = Some(places);
                self.save_failed = false;
            }
            Err(error) => {
                if !self.save_failed {
                    tracing::error!(%error, "cannot write how far the web logs were read");
                }
                self.save_failed = true;
            }
        }
    }

    fn wait(&mut self, duration: Duration) {
        let deadline = Instant::now() + duration;
        while !self.stopping() {
            self.note_settled();
            self.save_from_time_to_time();
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            thread::sleep(left.min(TICK));
        }
    }
}

/// `path`, which starts with `/`, in the folder `root`.
fn under(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}
