//! The firewall that goes off (TW-NET-028, ADR 0054).
//!
//! Every ten seconds, it looks at which firewalls are on. One that was on and is not any more is told, whoever turned it off and however: who did it is told by
//! `tw-core`, from the command or from what Windows writes.
//!
//! - **What was on is kept on disk**: one that does not come back after a restart of the machine is told too.
//! - **A firewall that starts again is left the time to**: an update stops it for a second or two.
//! - **On Linux, one that takes the place of another is no news.**

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tw_schema::{
    Action, Body, Event, EventId, Hostname, Source, SystemChange, SystemName, Timestamp, Trace,
};

use crate::client::{EventSender, Offer, Settled};
use crate::store::Store;

/// The `source` of every event of this module.
pub const SOURCE: &str = "scan.firewall";

/// The file in the state directory, and how it is written.
const FILE: &str = "firewall.json";
const FORMAT: &str = "tw.firewall/1";
const MAX_FILE: usize = 4096;

/// Time between two looks.
const INTERVAL: Duration = Duration::from_secs(10);

/// How long one may be off before it is told, and how long when the machine starts.
const PATIENCE: Duration = Duration::from_secs(20);
const AT_FIRST: Duration = Duration::from_secs(90);

/// Longest wait before looking at whether to stop.
const TICK: Duration = Duration::from_millis(200);

/// The running source. Stop it with [`Firewall::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct Firewall {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Firewall {
    /// Starts to look at the machine at `root`, from a new thread, and remembers in `store`.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(root: PathBuf, store: Store, sender: EventSender) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let mut teller = Teller {
            host: crate::host::this_host().map_err(io::Error::other)?,
            source: Source::new(SOURCE).map_err(io::Error::other)?,
            sender,
        };
        let mut watched = Watched::new(load(&store), Instant::now());
        let stopping = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("tw-sensor-firewall".to_owned())
            .spawn(move || {
                let mut is_blind = false;
                while !stopping.load(Ordering::SeqCst) {
                    match tw_os::firewall::on(&root) {
                        Ok(on) => {
                            is_blind = false;
                            look(&mut watched, &on, &mut teller, &store);
                        }
                        Err(error) => {
                            if !std::mem::replace(&mut is_blind, true) {
                                tracing::warn!(%error, "whether the firewall is on is not known");
                            }
                        }
                    }
                    let next = Instant::now() + INTERVAL;
                    while Instant::now() < next && !stopping.load(Ordering::SeqCst) {
                        thread::sleep(TICK);
                    }
                }
            })?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    /// Stops looking. Call it before the client stops.
    pub fn stop(mut self) {
        self.shut_down();
    }

    fn shut_down(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                tracing::error!("the firewall thread panicked");
            }
        }
    }
}

impl Drop for Firewall {
    fn drop(&mut self) {
        self.shut_down();
    }
}

fn look(watched: &mut Watched, on: &BTreeSet<&str>, teller: &mut Teller, store: &Store) {
    let before = watched.was_on.clone();
    let gone = watched.look(on, Instant::now());
    // Not told: it is asked again at the next look.
    if !gone.is_empty() && !teller.tell(&gone) {
        watched.was_on = before;
        return;
    }
    if watched.was_on == before && watched.is_kept {
        return;
    }
    match save(store, &watched.was_on) {
        Ok(()) => watched.is_kept = true,
        Err(error) => tracing::error!(%error, "cannot write which firewall was on"),
    }
}

/// Which firewalls were on.
#[derive(Debug)]
struct Watched {
    was_on: BTreeSet<String>,
    /// Those that are not any more, and since when.
    missing: BTreeMap<String, Instant>,
    started: Instant,
    /// Whether the file on disk says the same.
    is_kept: bool,
}

impl Watched {
    /// From what the last run knew: nothing at the first one, which takes what it sees as it is.
    fn new(known: Option<BTreeSet<String>>, now: Instant) -> Self {
        Self {
            is_kept: known.is_some(),
            was_on: known.unwrap_or_default(),
            missing: BTreeMap::new(),
            started: now,
        }
    }

    /// Those that are not `on` any more, and for long enough. Each is given once.
    fn look(&mut self, on: &BTreeSet<&str>, now: Instant) -> Vec<String> {
        self.missing.retain(|name, _| !on.contains(name.as_str()));
        for name in &self.was_on {
            if !on.contains(name.as_str()) {
                self.missing.entry(name.clone()).or_insert(now);
            }
        }
        // Those of a machine that just started may not be there yet.
        let is_starting = now.saturating_duration_since(self.started) < AT_FIRST;
        let is_late =
            |since: &Instant| !is_starting && now.saturating_duration_since(*since) >= PATIENCE;
        let gone: Vec<String> = self
            .missing
            .iter()
            .filter(|(_, since)| is_late(since))
            .map(|(name, _)| name.clone())
            .collect();
        for name in &gone {
            self.missing.remove(name);
            self.was_on.remove(name);
        }
        for name in on {
            if !self.was_on.contains(*name) {
                self.was_on.insert((*name).to_owned());
            }
        }
        // On Windows, each kind of network has its own.
        if cfg!(unix) && !on.is_empty() {
            return Vec::new();
        }
        gone
    }
}

struct Teller {
    host: Hostname,
    source: Source,
    sender: EventSender,
}

impl Teller {
    /// Tells that these are off, in one event; whether it is in the queue.
    fn tell(&mut self, names: &[String]) -> bool {
        let Ok(action) = Action::new("system") else {
            return false;
        };
        let event = Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: self.source.clone(),
            action,
            body: Body::System(SystemChange {
                what: Trace::FirewallOff,
                name: Some(SystemName::truncating(names.join(", "))),
                exe: None,
                pid: None,
                command: None,
                user: None,
                is_suspicious: true,
            }),
            container: None,
            caused_by: None,
            seals: Vec::new(),
        };
        matches!(
            self.sender.offer(&event, &Settled::default()),
            Offer::Queued
        )
    }
}

/// What is kept from one run to the next.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    format: String,
    on: BTreeSet<String>,
}

fn save(store: &Store, on: &BTreeSet<String>) -> io::Result<()> {
    let kept = Kept {
        format: FORMAT.to_owned(),
        on: on.clone(),
    };
    let bytes = serde_json::to_vec(&kept).map_err(io::Error::other)?;
    store.replace(FILE, &bytes)
}

/// What the last run knew. A damaged file is reported, and the run is then like the first one.
fn load(store: &Store) -> Option<BTreeSet<String>> {
    let parse = |bytes: Vec<u8>| {
        let kept: Kept = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if kept.format == FORMAT {
            Ok(kept.on)
        } else {
            Err(io::Error::other(format!("its format is not {FORMAT}")))
        }
    };
    let read = store.read(FILE, MAX_FILE);
    read.and_then(|bytes| bytes.map(parse).transpose())
        .unwrap_or_else(|error| {
            tracing::error!(
                path = %store.path(FILE).display(), %error,
                "cannot read which firewall was on: this run is like the first one"
            );
            None
        })
}

#[cfg(test)]
mod tests;
