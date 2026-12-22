//! The pacing of reports on events the engine missed (ADR 0013): at once, then at most once an
//! hour, each with the count since the last report, and a last time when the engine stops.
//!
//! Times are monotonic instants passed in by the caller, so a wall clock that steps never
//! hastens or delays a report.

use std::time::{Duration, Instant};

use tw_schema::alert::EventsDropped;

/// How long before engine drops are reported again.
const DROPS_EVERY: Duration = Duration::from_secs(3600);

/// Paces the reports of events the engine missed.
#[derive(Debug, Default)]
pub(crate) struct DropReporter {
    /// The drop count at the last report.
    reported: u64,
    last: Option<Instant>,
}

impl DropReporter {
    /// A report, if the engine missed events since the last one and the last is an hour old;
    /// `total` is the engine's drop count since start.
    pub(crate) fn check(&mut self, total: u64, now: Instant) -> Option<EventsDropped> {
        if self.last.is_some_and(|last| now < last + DROPS_EVERY) {
            return None;
        }
        let report = self.rest(total)?;
        self.last = Some(now);
        Some(report)
    }

    /// A report of what was not reported yet, however recent the last one: for when the engine
    /// stops, or an attacker who floods it just before a restart leaves no trace.
    pub(crate) fn rest(&mut self, total: u64) -> Option<EventsDropped> {
        if total <= self.reported {
            return None;
        }
        let report = EventsDropped {
            dropped: total - self.reported,
            dropped_total: total,
        };
        self.reported = total;
        Some(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    fn report(dropped: u64, dropped_total: u64) -> Option<EventsDropped> {
        Some(EventsDropped {
            dropped,
            dropped_total,
        })
    }

    #[test]
    fn drops_are_reported_at_once_then_at_most_once_an_hour() {
        let mut drops = DropReporter::default();
        let mut now = Instant::now();
        assert_eq!(drops.check(0, now), None);
        assert_eq!(drops.check(9, now), report(9, 9));
        now += 3599 * SECOND;
        assert_eq!(drops.check(50, now), None);
        now += SECOND;
        assert_eq!(drops.check(50, now), report(41, 50));
        // No new drops: nothing to report, however long it has been.
        now += 10 * 3600 * SECOND;
        assert_eq!(drops.check(50, now), None);
        assert_eq!(drops.check(51, now), report(1, 51));
    }

    #[test]
    fn the_last_report_does_not_wait_for_the_hour() {
        let mut drops = DropReporter::default();
        let now = Instant::now();
        assert_eq!(drops.rest(0), None);
        assert_eq!(drops.check(9, now), report(9, 9));
        assert_eq!(drops.check(12, now), None);
        assert_eq!(drops.rest(12), report(3, 12));
        assert_eq!(drops.rest(12), None);
    }
}
