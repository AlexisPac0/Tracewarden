//! In-process event bus: one publisher side, several subscribers, bounded memory.
//!
//! Every subscriber (later: the engine, storage) receives every event, through its own bounded
//! queue. Publishing never waits: if a subscriber's queue is full, the event is dropped for
//! that subscriber only and counted. A slow subscriber can therefore never stall the others or
//! the sensor connection, and memory use stays bounded under an event flood. Drop counters are
//! what the "events dropped" self-protection alert will read.
//!
//! Design choices are recorded in `docs/adr/0007-event-schema-implementation-and-bus.md`.
//!
//! ```
//! use std::num::NonZeroUsize;
//! use tw_core::bus::Bus;
//!
//! let capacity = NonZeroUsize::new(1024).ok_or("zero capacity")?;
//! let mut builder = Bus::builder();
//! let engine = builder.subscribe("engine", capacity);
//! let bus = builder.build();
//!
//! bus.publish("event");
//! assert_eq!(engine.try_recv().as_deref(), Some(&"event"));
//! assert_eq!(bus.stats().published, 1);
//! # Ok::<(), &str>(())
//! ```

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Weak};
use std::time::Duration;

/// Sets up a [`Bus`]: subscribers are registered here, before the bus exists.
///
/// Fixing the subscriber list up front means publishing never takes a lock.
#[derive(Debug)]
pub struct BusBuilder<T> {
    slots: Vec<Slot<T>>,
}

impl<T> BusBuilder<T> {
    /// Adds a subscriber whose queue holds at most `capacity` events.
    ///
    /// `name` identifies the subscriber in [`Bus::subscriber_stats`].
    pub fn subscribe(&mut self, name: &'static str, capacity: NonZeroUsize) -> Subscriber<T> {
        let (sender, receiver) = mpsc::sync_channel(capacity.get());
        let dropped = Arc::new(AtomicU64::new(0));
        self.slots.push(Slot {
            name,
            sender,
            delivered: AtomicU64::new(0),
            dropped: Arc::clone(&dropped),
        });
        Subscriber {
            name,
            receiver,
            dropped,
        }
    }

    /// Finishes the setup; no subscriber can be added afterwards.
    #[must_use]
    pub fn build(self) -> Bus<T> {
        Bus {
            inner: Arc::new(Inner {
                published: AtomicU64::new(0),
                slots: self.slots,
            }),
        }
    }
}

impl<T> Default for BusBuilder<T> {
    fn default() -> Self {
        Self { slots: Vec::new() }
    }
}

/// Publisher side of the bus. Cheap to clone: clones share the same queues and counters.
///
/// When every clone is dropped, subscribers receive what is left in their queue, then see
/// the end of the stream.
#[derive(Debug)]
pub struct Bus<T> {
    inner: Arc<Inner<T>>,
}

#[derive(Debug)]
struct Inner<T> {
    published: AtomicU64,
    slots: Vec<Slot<T>>,
}

/// One subscriber's queue and counters, as seen from the publisher side.
#[derive(Debug)]
struct Slot<T> {
    name: &'static str,
    sender: SyncSender<Arc<T>>,
    delivered: AtomicU64,
    /// Shared with the subscriber, which reads it even after the bus is gone.
    dropped: Arc<AtomicU64>,
}

// Written by hand: `#[derive(Clone)]` would require `T: Clone`, but only the `Arc` is cloned.
impl<T> Clone for Bus<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> Bus<T> {
    /// Starts setting up a bus.
    #[must_use]
    pub fn builder() -> BusBuilder<T> {
        BusBuilder::default()
    }

    /// Sends `message` to every subscriber, without ever waiting.
    ///
    /// The message is allocated once and shared. A subscriber whose queue is full, or that
    /// was dropped, does not get it, and its drop counter goes up.
    pub fn publish(&self, message: T) {
        let message = Arc::new(message);
        // Relaxed ordering everywhere: these are statistics. They need to be exact, which
        // atomic additions guarantee, not ordered with respect to other memory operations.
        self.inner.published.fetch_add(1, Ordering::Relaxed);
        for slot in &self.inner.slots {
            match slot.sender.try_send(Arc::clone(&message)) {
                Ok(()) => slot.delivered.fetch_add(1, Ordering::Relaxed),
                Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                    slot.dropped.fetch_add(1, Ordering::Relaxed)
                }
            };
        }
    }

    /// Totals across all subscribers.
    ///
    /// Each counter is exact, but while events are being published the three are read one
    /// after the other, not at a single instant. Once publishing stops,
    /// `delivered + dropped == published * number of subscribers`.
    #[must_use]
    pub fn stats(&self) -> BusStats {
        self.inner.stats()
    }

    /// Counters of each subscriber, in the order they subscribed.
    #[must_use]
    pub fn subscriber_stats(&self) -> Vec<SubscriberStats> {
        self.inner.subscriber_stats()
    }

    /// A handle that reads the counters without keeping the bus open: subscribers see it
    /// closed once every [`Bus`] is dropped, even while monitors remain.
    #[must_use]
    pub fn monitor(&self) -> BusMonitor<T> {
        BusMonitor {
            inner: Arc::downgrade(&self.inner),
        }
    }
}

impl<T> Inner<T> {
    fn stats(&self) -> BusStats {
        let (delivered, dropped) = self
            .subscriber_stats()
            .iter()
            .fold((0, 0), |(delivered, dropped), s| {
                (delivered + s.delivered, dropped + s.dropped)
            });
        BusStats {
            published: self.published.load(Ordering::Relaxed),
            delivered,
            dropped,
        }
    }

    fn subscriber_stats(&self) -> Vec<SubscriberStats> {
        self.slots
            .iter()
            .map(|slot| SubscriberStats {
                name: slot.name,
                delivered: slot.delivered.load(Ordering::Relaxed),
                dropped: slot.dropped.load(Ordering::Relaxed),
            })
            .collect()
    }
}

/// Reads a [`Bus`]'s counters without keeping it open, for status. Made by [`Bus::monitor`].
#[derive(Debug)]
pub struct BusMonitor<T> {
    inner: Weak<Inner<T>>,
}

// Written by hand, as for `Bus`: only the `Weak` is cloned.
impl<T> Clone for BusMonitor<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Weak::clone(&self.inner),
        }
    }
}

impl<T> BusMonitor<T> {
    /// As [`Bus::stats`]; `None` once every [`Bus`] is dropped.
    #[must_use]
    pub fn stats(&self) -> Option<BusStats> {
        self.inner.upgrade().map(|inner| inner.stats())
    }

    /// As [`Bus::subscriber_stats`]; `None` once every [`Bus`] is dropped.
    #[must_use]
    pub fn subscriber_stats(&self) -> Option<Vec<SubscriberStats>> {
        self.inner.upgrade().map(|inner| inner.subscriber_stats())
    }
}

/// Receiving side of one subscription. Single consumer: give it to the thread that processes
/// the events.
#[derive(Debug)]
pub struct Subscriber<T> {
    name: &'static str,
    receiver: Receiver<Arc<T>>,
    dropped: Arc<AtomicU64>,
}

impl<T> Subscriber<T> {
    /// Name given when subscribing.
    #[must_use]
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// Events this subscriber missed because its queue was full. Final once the end of the
    /// stream was seen: nothing can publish any more.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Waits for the next event. Returns `None` once the queue is empty and every [`Bus`]
    /// clone is gone, which is the signal to shut down.
    #[must_use]
    pub fn recv(&self) -> Option<Arc<T>> {
        self.receiver.recv().ok()
    }

    /// Returns the next event if one is waiting, without blocking.
    #[must_use]
    pub fn try_recv(&self) -> Option<Arc<T>> {
        self.receiver.try_recv().ok()
    }

    /// Waits at most `timeout` for the next event, telling a quiet period from the end of the
    /// stream: a subscriber that works between events (syncing, pruning) needs both.
    #[must_use]
    pub fn recv_timeout(&self, timeout: Duration) -> Recv<T> {
        match self.receiver.recv_timeout(timeout) {
            Ok(message) => Recv::Message(message),
            Err(RecvTimeoutError::Timeout) => Recv::Timeout,
            Err(RecvTimeoutError::Disconnected) => Recv::Closed,
        }
    }
}

/// Result of [`Subscriber::recv_timeout`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recv<T> {
    /// The next event.
    Message(Arc<T>),
    /// Nothing arrived in time; the bus is still open.
    Timeout,
    /// The queue is empty and every [`Bus`] clone is gone: time to shut down.
    Closed,
}

/// Totals for a [`Bus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BusStats {
    /// Events passed to [`Bus::publish`].
    pub published: u64,
    /// Events placed in a subscriber's queue, summed over subscribers.
    pub delivered: u64,
    /// Events a subscriber missed because its queue was full or it was gone, summed over
    /// subscribers.
    pub dropped: u64,
}

/// Counters of one subscriber.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubscriberStats {
    /// Name given when subscribing.
    pub name: &'static str,
    /// Events placed in this subscriber's queue.
    pub delivered: u64,
    /// Events this subscriber missed.
    pub dropped: u64,
}
