//! What programs use the processor for (TW-EXE-013, TW-EXE-023, ADR 0058): those that mine without saying so.
//!
//! Every minute, `linux` reads how long each process had the processor, which the kernel counts anyway. On Windows, the script of the `eventlog` module does.
//! One that takes a lot is looked at closer: whether its memory is laid out as Monero wants, and whether it is connected to another machine. What is in its memory is
//! never read.
//!
//! What a program says of itself when it starts is told by the sources that see it start.

#[cfg(unix)]
mod linux;

use std::io;
use std::net::IpAddr;

use tw_schema::{
    Action, Argv, Body, Event, EventId, FilePath, Hostname, Process, ProcessTarget, Source, Start,
    Target, Timestamp, Work,
};

use crate::client::{EventSender, Offer, Settled};
#[cfg(unix)]
pub use linux::Worked;

/// The `source` of every event of this module.
pub const SOURCE: &str = "scan.work";

/// The `action` of every event of this module.
pub const ACTION: &str = "work";

/// A process that is worth a word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Worker {
    /// The process, with the program that started it.
    pub(crate) actor: Process,
    /// Its own program.
    pub(crate) exe: FilePath,
    /// What it was asked.
    pub(crate) argv: Vec<String>,
    /// What an interpreter runs.
    pub(crate) script: Option<FilePath>,
    /// Whether it is in a container.
    pub(crate) own_network: bool,
}

/// Tells what they do.
#[derive(Debug)]
pub(crate) struct Teller {
    host: Hostname,
    source: Source,
    action: Action,
    sender: EventSender,
}

impl Teller {
    pub(crate) fn new(sender: EventSender) -> io::Result<Self> {
        Ok(Self {
            host: crate::host::this_host().map_err(io::Error::other)?,
            source: Source::new(SOURCE).map_err(io::Error::other)?,
            action: Action::new(ACTION).map_err(io::Error::other)?,
            sender,
        })
    }

    /// Tells it; whether it is in the queue.
    pub(crate) fn tell(&self, worker: Worker, work: Work) -> bool {
        let uid = worker.actor.uid;
        let event = Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: self.source.clone(),
            action: self.action.clone(),
            body: Body::Act {
                actor: worker.actor,
                target: Target::Process(ProcessTarget {
                    exe: worker.exe,
                    argv: Argv::truncating(worker.argv),
                    start: Start {
                        uid: Some(uid),
                        script: worker.script,
                        own_network: worker.own_network,
                        work: Some(work),
                        ..Start::default()
                    },
                }),
            },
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

/// Whether `ip` is on the Internet, and not on this machine or in the same house.
pub(crate) fn is_far(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            let is_shared = a == 100 && (64..128).contains(&b);
            !(ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || is_shared)
        }
        IpAddr::V6(ip) => {
            let first = ip.segments()[0];
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || first & 0xfe00 == 0xfc00
                || first & 0xffc0 == 0xfe80)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_house_is_not_the_internet() {
        for near in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.2",
            "169.254.3.4",
            "100.100.1.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:10.0.0.1",
            "0.0.0.0",
        ] {
            assert!(!is_far(near.parse().unwrap()), "{near}");
        }
        for far in [
            "203.0.113.7",
            "100.1.2.3",
            "2001:db8::7",
            "::ffff:203.0.113.7",
        ] {
            assert!(is_far(far.parse().unwrap()), "{far}");
        }
    }
}
