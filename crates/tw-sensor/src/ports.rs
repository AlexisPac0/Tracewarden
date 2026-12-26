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

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use tw_schema::{PortTarget, Process, Protocol, Target};

use crate::client::EventSender;
use crate::store::Store;
use crate::teller::{self, Subject, Told};
#[cfg(windows)]
pub(crate) use known::FIRST_PICKED;
use known::Place;
#[cfg(unix)]
pub use linux::{Ports, PortsConfig};

/// The `source` of every event of this module.
pub const SOURCE: &str = "scan.ports";

/// The program of a port that nobody holds.
pub const UNKNOWN: &str = "unknown";

static PORTS: Subject = Subject {
    source: SOURCE,
    actions: ["found", "listen"],
    file: "ports.json",
    format: "tw.ports/1",
    quiet: Duration::from_secs(600),
    what: "which programs wait on a port",
};

/// Tells who waits, and remembers whom it told.
pub(crate) struct Teller(teller::Teller<Place>);

impl Teller {
    pub(crate) fn new(
        store: Store,
        sender: EventSender,
        stop: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        teller::Teller::new(&PORTS, store, sender, stop).map(Self)
    }

    /// See [`teller::Teller::first_look_is_over`].
    pub(crate) fn first_look_is_over(&mut self) {
        self.0.first_look_is_over();
    }

    /// Tells that `actor` waits there; returns `false` if the source stopped first.
    pub(crate) fn tell(
        &mut self,
        protocol: Protocol,
        on: SocketAddr,
        actor: Process,
        at_first: bool,
    ) -> bool {
        let place = Place::of(actor.exe.as_ref(), protocol, on);
        let told = self.0.tell(place, at_first, actor, |is_new| {
            Target::Port(PortTarget {
                protocol,
                address: on.ip(),
                number: on.port(),
                is_new,
            })
        });
        !matches!(told, Told::Stopped)
    }

    /// See [`teller::Teller::save`].
    pub(crate) fn save(&mut self) {
        self.0.save();
    }

    /// See [`teller::Teller::finish`].
    pub(crate) fn finish(&mut self) {
        self.0.finish();
    }
}
