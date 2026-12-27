//! Tells what a program does, and says whether it was ever seen doing it.
//!
//! What was seen is kept on disk, once `tw-core` has the events: something is new once, whatever starts again. What is known is told again from time to
//! time, for the rules that do not care whether it is new.

use std::collections::HashMap;
use std::hash::Hash;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tw_schema::{Action, Body, Event, EventId, Hostname, Process, Source, Target, Timestamp};

use crate::client::{EventSender, Offer, Settled};
use crate::store::Store;

/// Longest sleep between two looks at the stop flag.
const TICK: Duration = Duration::from_millis(50);

/// How long a stop waits for `tw-core` to have the last events.
const STOP_GRACE: Duration = Duration::from_millis(500);

/// Most places remembered. A program that makes one more each time has the oldest forgotten: it is told again.
const MAX_PLACES: usize = 2000;

/// Most bytes read back: far more than so many places take.
const MAX_FILE: usize = 16 << 20;

/// What is told, and where it is remembered.
#[derive(Debug)]
pub(crate) struct Subject {
    /// The `source` of the events.
    pub(crate) source: &'static str,
    /// Their `action` for what was there at the first look, and for the rest.
    pub(crate) actions: [&'static str; 2],
    /// The file in the state directory, and its format.
    pub(crate) file: &'static str,
    pub(crate) format: &'static str,
    /// How long what is known is not told again.
    pub(crate) quiet: Duration,
    /// For the log, if the file cannot be read or written.
    pub(crate) what: &'static str,
}

/// What became of something that was to be told.
#[derive(Debug)]
pub(crate) enum Told {
    /// The source stopped first.
    Stopped,
    /// It is in the queue.
    Yes,
    /// It is known, and was told a moment ago: this one was not.
    NotAgain(Box<Event>),
}

/// Tells it. `P` is what makes something the same as before.
pub(crate) struct Teller<P> {
    subject: &'static Subject,
    store: Store,
    sender: EventSender,
    host: Hostname,
    source: Source,
    found: Action,
    next: Action,
    stop: Arc<AtomicBool>,
    is_first_run: bool,
    /// Before the end of the first look, nothing is known of this machine.
    has_looked: bool,
    known: Known<P>,
    /// When each place was told.
    told: HashMap<P, Instant>,
    settled: Settled,
    /// How many events were put in the queue.
    offered: u64,
    /// Whether `known` is not on disk as it is here.
    unsaved: bool,
    /// Whether the last write failed, so the failure is reported once.
    save_failed: bool,
}

impl<P: Clone + Eq + Hash + Serialize + DeserializeOwned> Teller<P> {
    pub(crate) fn new(
        subject: &'static Subject,
        store: Store,
        sender: EventSender,
        stop: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        let known = load(subject, &store);
        let [found, next] = subject.actions;
        Ok(Self {
            subject,
            host: crate::host::this_host().map_err(io::Error::other)?,
            source: Source::new(subject.source).map_err(io::Error::other)?,
            found: Action::new(found).map_err(io::Error::other)?,
            next: Action::new(next).map_err(io::Error::other)?,
            is_first_run: known.is_none(),
            has_looked: false,
            known: known.unwrap_or_else(|| Known::new(subject.format)),
            store,
            sender,
            stop,
            told: HashMap::new(),
            settled: Settled::default(),
            offered: 0,
            // A machine where nothing was seen has a file too: the next run is not the first one.
            unsaved: true,
            save_failed: false,
        })
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// All that was there at the first look was told: what is known can be kept.
    pub(crate) fn first_look_is_over(&mut self) {
        self.has_looked = true;
    }

    /// Tells it, unless it is known and was told a moment ago. `target` is given whether it is new.
    pub(crate) fn tell(
        &mut self,
        place: P,
        at_first: bool,
        actor: Process,
        target: impl FnOnce(bool) -> Target,
    ) -> Told {
        let is_known = self.known.has(&place);
        let now = Instant::now();
        let quiet = self.subject.quiet;
        self.told
            .retain(|_, last| now.duration_since(*last) < quiet);
        let action = if at_first { &self.found } else { &self.next };
        let event = Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: self.source.clone(),
            action: action.clone(),
            body: Body::Act {
                actor,
                // What is there at the first look may have been for years.
                target: target(!is_known && !(self.is_first_run && at_first)),
            },
            container: None,
            caused_by: None,
            seals: Vec::new(),
        };
        if is_known && self.told.contains_key(&place) {
            return Told::NotAgain(Box::new(event));
        }
        match self.send(&event) {
            None => return Told::Stopped,
            Some(false) => return Told::Yes,
            Some(true) => {}
        }
        self.told.insert(place.clone(), now);
        if !is_known {
            self.known.learn(place);
            self.unsaved = true;
        }
        Told::Yes
    }

    /// Puts an event in the queue, waiting for room; returns `None` if the source stopped first, and whether the queue took it.
    pub(crate) fn send(&mut self, event: &Event) -> Option<bool> {
        loop {
            if self.stopping() {
                return None;
            }
            match self.sender.offer(event, &self.settled) {
                Offer::Queued => {
                    self.offered += 1;
                    return Some(true);
                }
                Offer::Full => thread::sleep(TICK),
                // The client stopped, or an event that cannot be encoded: it was reported.
                Offer::Refused => return Some(false),
            }
        }
    }

    /// Writes what is known, if it changed and `tw-core` has every event told.
    pub(crate) fn save(&mut self) {
        if !self.unsaved || !self.has_looked || self.settled.count() < self.offered {
            return;
        }
        let saved = serde_json::to_vec(&self.known)
            .map_err(io::Error::other)
            .and_then(|bytes| self.store.replace(self.subject.file, &bytes));
        match saved {
            Ok(()) => {
                self.unsaved = false;
                self.save_failed = false;
            }
            Err(error) => {
                if !self.save_failed {
                    tracing::error!(%error, "cannot write {}", self.subject.what);
                }
                self.save_failed = true;
            }
        }
    }

    /// Waits a moment for `tw-core` to have the last events: whatever it does not have by then is new again for the next run.
    pub(crate) fn finish(&mut self) {
        let deadline = Instant::now() + STOP_GRACE;
        while self.unsaved && self.settled.count() < self.offered && Instant::now() < deadline {
            thread::sleep(TICK);
        }
        self.save();
    }
}

/// Every place seen, the latest last.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Known<P> {
    format: String,
    places: Vec<P>,
}

impl<P: PartialEq> Known<P> {
    fn new(format: &str) -> Self {
        Self {
            format: format.to_owned(),
            places: Vec::new(),
        }
    }

    fn has(&self, place: &P) -> bool {
        self.places.contains(place)
    }

    fn learn(&mut self, place: P) {
        if self.places.len() >= MAX_PLACES {
            self.places.remove(0);
        }
        self.places.push(place);
    }
}

/// What the last run knew; `None` on the first one. A damaged file is reported, and the run is then like the first one.
fn load<P: DeserializeOwned>(subject: &Subject, store: &Store) -> Option<Known<P>> {
    let parse = |bytes: Vec<u8>| {
        let known: Known<P> = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if known.format != subject.format {
            return Err(io::Error::other(format!(
                "its format is not {}",
                subject.format
            )));
        }
        Ok(known)
    };
    let read = store.read(subject.file, MAX_FILE);
    read.and_then(|bytes| bytes.map(parse).transpose())
        .unwrap_or_else(|error| {
            tracing::error!(
                path = %store.path(subject.file).display(), %error,
                "cannot read {}: this run is like the first one", subject.what
            );
            None
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUBJECT: Subject = Subject {
        source: "test",
        actions: ["found", "next"],
        file: "places.json",
        format: "tw.places/1",
        quiet: Duration::from_secs(1),
        what: "places",
    };

    #[test]
    fn the_oldest_is_forgotten_and_a_damaged_file_is_a_first_run() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state")).unwrap();
        assert!(load::<usize>(&SUBJECT, &store).is_none());
        let mut known = Known::new(SUBJECT.format);
        for n in 0..=MAX_PLACES {
            known.learn(n);
        }
        let bytes = serde_json::to_vec(&known).unwrap();
        store.replace(SUBJECT.file, &bytes).unwrap();
        let read: Known<usize> = load(&SUBJECT, &store).unwrap();
        assert!(!read.has(&0) && read.has(&1) && read.has(&MAX_PLACES));
        for damaged in [
            "{\"format\":\"tw.places/2\",\"places\":[]}",
            "{\"format\":\"tw.places/1\",\"places\":[",
        ] {
            store.replace(SUBJECT.file, damaged.as_bytes()).unwrap();
            assert!(load::<usize>(&SUBJECT, &store).is_none(), "{damaged}");
        }
    }
}
