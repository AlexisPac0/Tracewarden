//! The ports source: tells when a program starts to wait for others (TW-NET-002, ADR 0024).
//!
//! `linux` reads the list of the kernel every 2 seconds. On Windows, the script of the `eventlog` module does (ADR 0037). Both look for the
//! program behind a port only when the port was not there before. What is read is written by the system, never by who waits.
//!
//! - **What it knew is kept on disk**, once `tw-core` has the events: a program is new once.
//! - **The first look of the first run is silent**: what waits is told, and known.
//! - **A port that nobody holds is told as well**: it is the kernel, or a program that hides.

mod known;
#[cfg(unix)]
mod linux;

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use tw_schema::{
    Action, Body, Event, EventId, Hostname, PortTarget, Process, Protocol, Source, Target,
    Timestamp,
};

use crate::client::{EventSender, Offer, Settled};
use crate::store::Store;
#[cfg(windows)]
pub(crate) use known::FIRST_PICKED;
use known::{Known, Place};
#[cfg(unix)]
pub use linux::{Ports, PortsConfig};

/// The `source` of every event of this module.
pub const SOURCE: &str = "scan.ports";

/// The program of a port that nobody holds.
pub const UNKNOWN: &str = "unknown";

/// Longest sleep between two looks at the stop flag.
const TICK: Duration = Duration::from_millis(50);

/// How long a stop waits for `tw-core` to have the last events.
const STOP_GRACE: Duration = Duration::from_millis(500);

/// How long a program that is known is not told again for the same place.
const QUIET: Duration = Duration::from_secs(600);

/// Tells who waits, and remembers whom it told.
pub(crate) struct Teller {
    store: Store,
    sender: EventSender,
    host: Hostname,
    source: Source,
    found: Action,
    listen: Action,
    stop: Arc<AtomicBool>,
    is_first_run: bool,
    /// Before the end of the first look, nothing is known of this machine.
    has_looked: bool,
    known: Known,
    /// When each place was told.
    told: HashMap<Place, Instant>,
    settled: Settled,
    /// How many events were put in the queue.
    offered: u64,
    /// Whether `known` is not on disk as it is here.
    unsaved: bool,
    /// Whether the last write failed, so the failure is reported once.
    save_failed: bool,
}

impl Teller {
    pub(crate) fn new(
        store: Store,
        sender: EventSender,
        stop: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        let known = known::load(&store);
        Ok(Self {
            host: crate::host::this_host().map_err(io::Error::other)?,
            source: Source::new(SOURCE).map_err(io::Error::other)?,
            found: Action::new("found").map_err(io::Error::other)?,
            listen: Action::new("listen").map_err(io::Error::other)?,
            is_first_run: known.is_none(),
            has_looked: false,
            known: known.unwrap_or_default(),
            store,
            sender,
            stop,
            told: HashMap::new(),
            settled: Settled::default(),
            offered: 0,
            // A machine without any port has a file too: the next run is not the first one.
            unsaved: true,
            save_failed: false,
        })
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Every port of the first look was told: what is known can be kept.
    pub(crate) fn first_look_is_over(&mut self) {
        self.has_looked = true;
    }

    /// Puts an event in the queue, waiting for room; returns `false` if the source stopped first.
    pub(crate) fn tell(
        &mut self,
        protocol: Protocol,
        on: SocketAddr,
        actor: Process,
        at_first: bool,
    ) -> bool {
        let place = Place::of(actor.exe.as_ref(), protocol, on);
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
                    protocol,
                    address: on.ip(),
                    number: on.port(),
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

    /// Writes what is known, if it changed and `tw-core` has every event told.
    pub(crate) fn save(&mut self) {
        // Before the first look, nothing is known of this machine.
        if !self.unsaved || !self.has_looked || self.settled.count() < self.offered {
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

    /// Waits a moment for `tw-core` to have the last events: whatever it does not have by then is new again for the next run.
    pub(crate) fn finish(&mut self) {
        let deadline = Instant::now() + STOP_GRACE;
        while self.unsaved && self.settled.count() < self.offered && Instant::now() < deadline {
            thread::sleep(TICK);
        }
        self.save();
    }
}
