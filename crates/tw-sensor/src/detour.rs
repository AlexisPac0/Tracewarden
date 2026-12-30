//! What comes to stand between this machine and the web (TW-NET-032 to TW-NET-035, ADR 0060): a certificate that can vouch for any site, a proxy, another server of names,
//! a site whose place is written by hand.
//!
//! Every ten seconds, it looks at what is there. What was not there before is told, whoever put it: who did it is told by `tw-core`, from the command.
//!
//! - **What was there is kept on disk**, and the first look only fills it: what is there is known.
//! - **Something is forgotten once it was gone for ten minutes**: a file that is written again is not there for a moment.
//! - **On Windows, the settings of someone can only be read while their session is open.** The first time that someone is seen, what they have is known too.
//! - A certificate is sent as it is, and read by `tw-core`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tw_os::base64;
use tw_os::detour::{self, Found, Looker, Seen};
use tw_schema::{
    Action, Body, CommandLine, Event, EventId, Hostname, Source, SystemChange, SystemName,
    Timestamp, Trace, UserName,
};

use crate::client::{EventSender, Offer, Settled};
use crate::store::Store;

/// The `source` of every event of this module.
pub const SOURCE: &str = "scan.detour";

/// The file in the state directory, and how it is written.
const FILE: &str = "detour.json";
const FORMAT: &str = "tw.detour/1";
const MAX_FILE: usize = 1024 * 1024;

/// Time between two looks.
const INTERVAL: Duration = Duration::from_secs(10);

/// How long something has to be gone to be news again.
const GONE: Duration = Duration::from_secs(600);

/// Longest wait before looking at whether to stop.
const TICK: Duration = Duration::from_millis(200);

/// Most bytes of a certificate that are sent: with 64 letters, as much as a command holds.
const MOST_OF_ONE: usize = CommandLine::MAX_LEN / 4 * 3;

/// Most names in one event, when several come at once.
const MOST_NAMES: usize = 5;

/// Most things that are remembered.
const MOST_KNOWN: usize = 8192;

/// The running source. Stop it with [`Detours::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct Detours {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Detours {
    /// Starts to look at the machine at `root`, from a new thread, and remembers in `store`.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(root: PathBuf, store: Store, sender: EventSender) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let teller = Teller {
            host: crate::host::this_host().map_err(io::Error::other)?,
            source: Source::new(SOURCE).map_err(io::Error::other)?,
            action: Action::new("system").map_err(io::Error::other)?,
            sender,
        };
        let mut known = Known::new(load(&store));
        let stopping = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("tw-sensor-detour".to_owned())
            .spawn(move || {
                let mut looker = Looker::default();
                while !stopping.load(Ordering::SeqCst) {
                    let seen = looker.look(&root);
                    let new = known.look(&seen, Instant::now());
                    for group in groups(new) {
                        // Not told: it is new again at the next look.
                        if !teller.tell(&group) {
                            known.forget(&group);
                        }
                    }
                    if known.has_changed {
                        match save(&store, &known) {
                            Ok(()) => known.has_changed = false,
                            Err(error) => {
                                tracing::error!(%error, "cannot write what stands before the web");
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
                tracing::error!("the thread that looks at what stands before the web panicked");
            }
        }
    }
}

impl Drop for Detours {
    fn drop(&mut self) {
        self.shut_down();
    }
}

/// What was there.
#[derive(Debug, Default)]
struct Known {
    /// Whose it is, by what tells each from the others.
    there: BTreeMap<String, Option<String>>,
    /// The people that were seen.
    people: BTreeSet<String>,
    /// Those that are not there any more, and since when.
    missing: HashMap<String, Instant>,
    /// Whether it is the first look ever.
    is_first: bool,
    /// Whether the file on disk says something else.
    has_changed: bool,
}

impl Known {
    /// From what the last run knew: nothing at the first one, which takes what it sees as it is.
    fn new(kept: Option<Kept>) -> Self {
        let is_first = kept.is_none();
        let kept = kept.unwrap_or_default();
        Self {
            there: kept.there,
            people: kept.people,
            missing: HashMap::new(),
            is_first,
            has_changed: is_first,
        }
    }

    /// What was not there before. Each is given once.
    fn look(&mut self, seen: &Seen, now: Instant) -> Vec<Found> {
        let is_first = std::mem::take(&mut self.is_first);
        let mut new = Vec::new();
        let mut there = BTreeSet::new();
        for found in &seen.found {
            if !there.insert(found.id.as_str()) {
                continue;
            }
            self.missing.remove(&found.id);
            if self.there.contains_key(&found.id) || self.there.len() >= MOST_KNOWN {
                continue;
            }
            self.there.insert(found.id.clone(), found.user.clone());
            self.has_changed = true;
            let is_of_a_new_one = found
                .user
                .as_ref()
                .is_some_and(|user| !self.people.contains(user));
            if !is_first && !is_of_a_new_one {
                new.push(found.clone());
            }
        }
        for person in &seen.people {
            if self.people.insert(person.clone()) {
                self.has_changed = true;
            }
        }
        let before = self.there.len();
        let missing = &mut self.missing;
        self.there.retain(|id, user| {
            let could_be_read = user.as_ref().is_none_or(|user| seen.people.contains(user));
            if there.contains(id.as_str()) || !could_be_read {
                return true;
            }
            let since = *missing.entry(id.clone()).or_insert(now);
            now.saturating_duration_since(since) < GONE
        });
        self.missing.retain(|id, _| self.there.contains_key(id));
        self.has_changed |= self.there.len() != before;
        new
    }

    fn forget(&mut self, group: &[Found]) {
        for found in group {
            self.there.remove(&found.id);
        }
    }
}

/// What came together and is of one kind is told together: a file that sends thirty banks elsewhere is one thing. Each certificate is one.
fn groups(new: Vec<Found>) -> Vec<Vec<Found>> {
    let mut groups: Vec<Vec<Found>> = Vec::new();
    for found in new {
        let same = groups.iter_mut().find(|group| {
            let first = &group[0];
            matches!(found.what, Trace::SiteDiverted | Trace::DnsSet)
                && first.what == found.what
                && first.is_suspicious == found.is_suspicious
        });
        match same {
            Some(group) => group.push(found),
            None => groups.push(vec![found]),
        }
    }
    groups
}

struct Teller {
    host: Hostname,
    source: Source,
    action: Action,
    sender: EventSender,
}

impl Teller {
    /// Tells this in one event; whether it is in the queue.
    fn tell(&self, group: &[Found]) -> bool {
        let Some(change) = change(group) else {
            return true;
        };
        let event = Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: self.source.clone(),
            action: self.action.clone(),
            body: Body::System(change),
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

fn change(group: &[Found]) -> Option<SystemChange> {
    let first = group.first()?;
    let mut names: Vec<&str> = Vec::new();
    for found in group {
        if !names.contains(&found.name.as_str()) {
            names.push(&found.name);
        }
    }
    let others = names.len().saturating_sub(MOST_NAMES);
    names.truncate(MOST_NAMES);
    let mut name = names.join(", ");
    if others > 0 {
        name.push_str(&format!(" (+{others})"));
    }
    let command = if first.what == Trace::CertificateTrusted {
        detour::certificate(first, MOST_OF_ONE).map(|bytes| base64::encode(&bytes))
    } else {
        first.detail.clone()
    };
    Some(SystemChange {
        what: first.what,
        name: Some(SystemName::truncating(name)),
        exe: None,
        pid: None,
        command: command.map(CommandLine::truncating),
        user: first.user.as_deref().map(UserName::truncating),
        is_suspicious: if first.what == Trace::CertificateTrusted {
            !detour::is_usual(first)
        } else {
            first.is_suspicious
        },
    })
}

/// What is kept from one run to the next.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    format: String,
    there: BTreeMap<String, Option<String>>,
    people: BTreeSet<String>,
}

fn save(store: &Store, known: &Known) -> io::Result<()> {
    let kept = Kept {
        format: FORMAT.to_owned(),
        there: known.there.clone(),
        people: known.people.clone(),
    };
    let bytes = serde_json::to_vec(&kept).map_err(io::Error::other)?;
    store.replace(FILE, &bytes)
}

/// What the last run knew. A damaged file is reported, and the run is then like the first one.
fn load(store: &Store) -> Option<Kept> {
    let parse = |bytes: Vec<u8>| {
        let kept: Kept = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if kept.format == FORMAT {
            Ok(kept)
        } else {
            Err(io::Error::other(format!("its format is not {FORMAT}")))
        }
    };
    let read = store.read(FILE, MAX_FILE);
    read.and_then(|bytes| bytes.map(parse).transpose())
        .unwrap_or_else(|error| {
            tracing::error!(
                path = %store.path(FILE).display(), %error,
                "cannot read what stood before the web: this run is like the first one"
            );
            None
        })
}

#[cfg(test)]
mod tests;
