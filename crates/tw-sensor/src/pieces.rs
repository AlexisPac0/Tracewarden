//! Sends what is large in several events, a few at a time: the queue is for all sources, and one that filled it would have the others dropped. Whoever can write a
//! large file could blind the sensor with it.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use tw_schema::{Action, Body, Event, EventId, Hostname, RawText, Source, Timestamp};

use crate::client::{EventSender, Offer, Settled};

/// Most events of ours in the queue.
const MAX_IN_FLIGHT: u64 = 16;

/// How long one waits for a place.
const PATIENCE: Duration = Duration::from_secs(10);

/// How often a place is looked for.
const PAUSE: Duration = Duration::from_millis(5);

/// The events of one source, sent one after the other.
pub(crate) struct Pieces {
    host: Hostname,
    source: Source,
    sender: EventSender,
    settled: Settled,
    queued: u64,
}

impl Pieces {
    pub(crate) fn new(source: &str, sender: EventSender) -> io::Result<Self> {
        Ok(Self {
            host: crate::host::this_host().map_err(io::Error::other)?,
            source: Source::new(source).map_err(io::Error::other)?,
            sender,
            settled: Settled::default(),
            queued: 0,
        })
    }

    /// Puts an event in the queue, and waits for a place if there is none; whether it is there.
    pub(crate) fn send(&mut self, action: &str, body: Body, stop: &AtomicBool) -> bool {
        let Ok(action) = Action::new(action) else {
            return false;
        };
        let event = Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: self.source.clone(),
            action,
            body,
            container: None,
            caused_by: None,
            seals: Vec::new(),
        };
        let until = Instant::now() + PATIENCE;
        loop {
            if self.queued.saturating_sub(self.settled.count()) < MAX_IN_FLIGHT {
                match self.sender.offer(&event, &self.settled) {
                    Offer::Queued => {
                        self.queued += 1;
                        return true;
                    }
                    Offer::Refused => return false,
                    Offer::Full => {}
                }
            }
            if Instant::now() >= until || stop.load(Ordering::SeqCst) {
                return false;
            }
            thread::sleep(PAUSE);
        }
    }
}

/// `bytes` in parts that an event can hold.
pub(crate) fn parts(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes.chunks(RawText::MAX_LEN)
}

#[cfg(test)]
mod tests {
    use tw_schema::LogRecord;

    use super::*;
    use crate::client::{Client, ClientConfig};

    #[test]
    fn what_is_large_leaves_room_for_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let client = Client::start(ClientConfig::new(dir.path().join("none.sock"))).unwrap();
        let mut pieces = Pieces::new("test", client.sender()).unwrap();
        let body = || Body::Log(LogRecord::truncating(b"x"));
        let stop = AtomicBool::new(false);
        for _ in 0..MAX_IN_FLIGHT {
            assert!(pieces.send("x", body(), &stop));
        }
        // Nobody empties the queue: the next one waits, until it is told to stop.
        stop.store(true, Ordering::SeqCst);
        assert!(!pieces.send("x", body(), &stop));
        assert_eq!(client.stats().enqueued, MAX_IN_FLIGHT);
    }
}
