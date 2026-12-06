//! What `tracewarden status` shows (TW-UI-001), gathered from the parts of the running daemon.
//!
//! Every source is read without stopping its owner: atomic counters, a short lock on the list
//! of sensor connections and on the journal state, and a bus monitor that never keeps the bus
//! open. The figures are each exact but not all from one instant.

use std::time::Instant;

use tw_api::{
    BusStatus, JournalHead, JournalStatus, LastOpen, ListenerStatus, SensorConnection,
    SensorStatus, Status, SubscriberStatus,
};
use tw_schema::{Event, Timestamp};

use crate::bus::BusMonitor;
use crate::journal::OpenReport;
use crate::listener::{ListenerCounts, ListenerView};
use crate::storage::JournalStateView;

/// Everything status reads, cheap to clone and to hand to another thread.
#[derive(Debug, Clone)]
pub(crate) struct StatusSource {
    pub(crate) started_at: Timestamp,
    pub(crate) started: Instant,
    pub(crate) bus: BusMonitor<Event>,
    pub(crate) listener: ListenerView,
    pub(crate) journal: JournalStateView,
    pub(crate) last_open: LastOpen,
}

impl StatusSource {
    /// The daemon's state now.
    pub(crate) fn status(&self) -> Status {
        let journal = self.journal.read();
        Status {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            started_at: self.started_at,
            uptime_secs: self.started.elapsed().as_secs(),
            sensor: SensorStatus {
                connections: self
                    .listener
                    .sensors()
                    .into_iter()
                    .map(|sensor| SensorConnection {
                        pid: sensor.pid,
                        since: sensor.since,
                    })
                    .collect(),
            },
            bus: self.bus_status(),
            listener: listener_status(self.listener.counts()),
            journal: JournalStatus {
                head: journal.head.map(|anchor| JournalHead {
                    seq: anchor.seq,
                    hash: anchor.hash.to_string(),
                }),
                segments: journal.segments as u64,
                last_open: self.last_open,
            },
        }
    }

    fn bus_status(&self) -> BusStatus {
        // Both are `None` only once the bus is gone, during shutdown: zeros then.
        let totals = self.bus.stats().unwrap_or_default();
        BusStatus {
            published: totals.published,
            delivered: totals.delivered,
            dropped: totals.dropped,
            subscribers: self
                .bus
                .subscriber_stats()
                .unwrap_or_default()
                .into_iter()
                .map(|subscriber| SubscriberStatus {
                    name: subscriber.name.to_owned(),
                    delivered: subscriber.delivered,
                    dropped: subscriber.dropped,
                })
                .collect(),
        }
    }
}

fn listener_status(counts: ListenerCounts) -> ListenerStatus {
    ListenerStatus {
        accepted: counts.accepted,
        refused_peer: counts.refused_peer,
        refused_busy: counts.refused_busy,
        events: counts.events,
        closed_clean: counts.closed_clean,
        bad_preamble: counts.bad_preamble,
        empty: counts.empty,
        oversized: counts.oversized,
        truncated: counts.truncated,
        invalid: counts.invalid,
        io_errors: counts.io_errors,
        cut_at_shutdown: counts.cut_at_shutdown,
    }
}

/// What the journal's last open found, in the API's terms.
pub(crate) fn last_open(report: &OpenReport) -> LastOpen {
    let crashes = u32::try_from(report.crashes.len()).unwrap_or(u32::MAX);
    match (&report.tampered, crashes) {
        (Some(_), crashes) => LastOpen::Quarantined { crashes },
        (None, 0) => LastOpen::Clean,
        (None, crashes) => LastOpen::CrashCut { crashes },
    }
}
