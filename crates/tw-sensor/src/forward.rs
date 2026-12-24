//! Records of a log of the system on their way to `tw-core`, and where reading them got to.
//!
//! What is kept on disk is the place of the last record that left the queue, so nothing is skipped in silence when the sensor stops: at worst, the
//! records of the last second are read twice.

use std::collections::VecDeque;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use tw_schema::Event;

use crate::client::{EventSender, Offer, Settled};

/// Most records handed to the queue and not settled yet: a quarter of the queue's default size,
/// so a flood of attempts leaves room for the other sources.
const MAX_IN_FLIGHT: usize = 256;

/// Wait before offering an event again to a full queue.
const FULL_QUEUE_WAIT: Duration = Duration::from_millis(20);

/// Least time between two writes of the place while records flow.
const SAVE_INTERVAL: Duration = Duration::from_secs(1);

/// How long a stop waits for the queue to be written, so fewer records are read twice.
const STOP_GRACE: Duration = Duration::from_millis(500);

/// How a place `P` is written to disk.
type Keep<P> = Box<dyn Fn(&P) -> io::Result<()> + Send>;

/// The places of the records in the queue, oldest first; `None` for a record without one.
#[derive(Debug)]
struct InFlight<P> {
    places: VecDeque<Option<P>>,
    /// How many of this source's events left the queue, the last time it was asked.
    settled: u64,
}

impl<P> InFlight<P> {
    /// Forgets the records that left the queue, `settled` in all; returns the place of the last
    /// one that has one.
    fn settle(&mut self, settled: u64) -> Option<P> {
        let mut last = None;
        while self.settled < settled {
            self.settled += 1;
            if let Some(Some(place)) = self.places.pop_front() {
                last = Some(place);
            }
        }
        last
    }
}

/// Sends the records of one source, and keeps the place of the last one that left.
pub(crate) struct Forwarder<P> {
    sender: EventSender,
    stop: Arc<AtomicBool>,
    settled: Settled,
    in_flight: InFlight<P>,
    keep: Keep<P>,
    /// The last record that left the queue, if it is not on disk yet.
    unsaved: Option<P>,
    last_save: Option<Instant>,
    /// Whether the last write failed, so the failure is reported once.
    save_failed: bool,
}

impl<P> Forwarder<P> {
    pub(crate) fn new(
        sender: EventSender,
        stop: Arc<AtomicBool>,
        keep: impl Fn(&P) -> io::Result<()> + Send + 'static,
    ) -> Self {
        Self {
            sender,
            stop,
            settled: Settled::default(),
            in_flight: InFlight {
                places: VecDeque::new(),
                settled: 0,
            },
            keep: Box::new(keep),
            unsaved: None,
            last_save: None,
            save_failed: false,
        }
    }

    /// Whether the source was asked to stop.
    pub(crate) fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Puts a record in the queue, waiting for room; returns `false` if the source stopped first.
    pub(crate) fn forward(&mut self, event: &Event, place: Option<P>) -> bool {
        loop {
            if self.stopping() {
                return false;
            }
            if self.in_flight.places.len() < MAX_IN_FLIGHT {
                match self.sender.offer(event, &self.settled) {
                    Offer::Queued => break,
                    Offer::Full => {}
                    // The client stopped, or an event that cannot be encoded: it was reported,
                    // and offering it again would not help.
                    Offer::Refused => return true,
                }
            }
            thread::sleep(FULL_QUEUE_WAIT);
            self.look();
        }
        self.in_flight.places.push_back(place);
        true
    }

    /// Reading got to `place` without a record to send.
    pub(crate) fn reached(&mut self, place: P) {
        // Not before those that are still in the queue.
        match self.in_flight.places.back_mut() {
            Some(last) => *last = Some(place),
            None => self.unsaved = Some(place),
        }
    }

    /// Notes what left the queue, and writes it down from time to time.
    pub(crate) fn look(&mut self) {
        self.note_settled();
        if self
            .last_save
            .is_none_or(|last| last.elapsed() >= SAVE_INTERVAL)
        {
            self.save();
        }
    }

    fn note_settled(&mut self) {
        if let Some(place) = self.in_flight.settle(self.settled.count()) {
            self.unsaved = Some(place);
        }
    }

    /// Writes the place, if it changed. A failure is reported once, and tried again later:
    /// reading goes on, at worst some records are read again after a restart.
    pub(crate) fn save(&mut self) {
        let Some(place) = &self.unsaved else {
            return;
        };
        self.last_save = Some(Instant::now());
        match (self.keep)(place) {
            Ok(()) => {
                self.unsaved = None;
                self.save_failed = false;
            }
            Err(error) => {
                if !self.save_failed {
                    tracing::error!(%error, "cannot write where reading the logs got to");
                }
                self.save_failed = true;
            }
        }
    }

    /// Sleeps for `duration`, waking early if the source stops.
    pub(crate) fn sleep(&mut self, duration: Duration) {
        let deadline = Instant::now() + duration;
        while !self.stopping() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            thread::sleep(left.min(FULL_QUEUE_WAIT));
            self.look();
        }
    }

    /// Waits a moment for the records already queued, and writes the place.
    pub(crate) fn finish(mut self) {
        let deadline = Instant::now() + STOP_GRACE;
        while !self.in_flight.places.is_empty() && Instant::now() < deadline {
            thread::sleep(FULL_QUEUE_WAIT);
            self.note_settled();
        }
        self.note_settled();
        self.save();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_place_to_keep_is_the_last_one_that_left_the_queue() {
        let mut in_flight = InFlight {
            places: VecDeque::new(),
            settled: 0,
        };
        assert_eq!(in_flight.settle(0), None);
        in_flight.places = [Some('a'), Some('b'), None, Some('d')].into();
        assert_eq!(in_flight.settle(0), None, "nothing left the queue");
        assert_eq!(in_flight.settle(1), Some('a'));
        assert_eq!(in_flight.settle(1), None, "nothing new");
        // The last record that left has no place: the one before it does.
        assert_eq!(in_flight.settle(3), Some('b'));
        assert_eq!(in_flight.places.len(), 1);
        assert_eq!(in_flight.settle(4), Some('d'));
    }
}
