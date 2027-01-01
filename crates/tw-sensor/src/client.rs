//! The sensor's connection to `tw-core` (ADR 0009).
//!
//! Sources hand events to an [`EventSender`], which never waits: the event is encoded and put
//! in a queue bounded both in events and in bytes, or dropped and counted if the queue is full.
//! One writer thread connects, sends the preamble, and writes the queued frames in order.
//!
//! - If `tw-core` is down, the writer retries with a backoff that doubles from
//!   [`ClientConfig::backoff_min`] to [`ClientConfig::backoff_max`]; events wait in the queue,
//!   then are dropped once it is full.
//! - If `tw-core` is slow, the socket buffer fills, the writer blocks, the queue fills, and
//!   events are dropped. Memory never grows with the number of events.
//! - A frame being written when the connection breaks is kept and written first on the next
//!   connection, so a clean `tw-core` restart loses nothing and keeps the order. It is resent
//!   once: if that write fails too, it is counted as lost, so a frame `tw-core` keeps refusing
//!   cannot block the queue. While idle, the writer checks every 100 ms whether `tw-core`
//!   closed the connection, so a restart is usually noticed before any event is at stake.
//!
//! A source that can read its events again, such as journald, uses [`EventSender::offer`]
//! instead: when the queue is full nothing is dropped, the source waits and offers the event
//! again, and [`Settled`] tells it which events left the queue.
//!
//! Resending never duplicates an event: `tw-core` publishes only whole frames, and a write that
//! failed did not hand it the whole frame.

use std::borrow::Cow;
use std::io::{self, Write};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tw_os::net::UnixStream;
use tw_schema::Event;
use tw_schema::framing;

use crate::sealing::Sealing;

/// How often an idle writer checks for a closed connection and for [`Client::stop`].
const IDLE_CHECK: Duration = Duration::from_millis(100);

/// How many times a frame interrupted by a broken connection is resent before it is counted
/// as lost.
const MAX_RESENDS: u8 = 1;

/// Longest sleep between two checks for [`Client::stop`] during a backoff.
const STOP_CHECK: Duration = Duration::from_millis(20);

/// Settings of a [`Client`]. Start from [`ClientConfig::new`] and change what you need.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientConfig {
    /// The socket `tw-core` listens on.
    pub socket: PathBuf,
    /// Most events waiting to be written (default 1024).
    pub queue_events: NonZeroUsize,
    /// Most bytes of frames waiting to be written (default 8 MiB), so a burst of large events
    /// cannot hold `queue_events` times the largest event.
    pub queue_bytes: NonZeroUsize,
    /// First wait before reconnecting (default 100 ms).
    pub backoff_min: Duration,
    /// Longest wait before reconnecting (default 5 s).
    pub backoff_max: Duration,
    /// The file of what the owner approved: the files in it are sealed (default none).
    pub approvals: Option<PathBuf>,
}

impl ClientConfig {
    /// The defaults, for the socket at `socket`.
    #[must_use]
    pub fn new(socket: PathBuf) -> Self {
        Self {
            socket,
            queue_events: NonZeroUsize::new(1024).unwrap_or(NonZeroUsize::MIN),
            queue_bytes: NonZeroUsize::new(8 * 1024 * 1024).unwrap_or(NonZeroUsize::MIN),
            backoff_min: Duration::from_millis(100),
            backoff_max: Duration::from_secs(5),
            approvals: None,
        }
    }
}

/// What the client did, since it started.
///
/// Each counter is exact; read while events flow, they are not all from one instant. Once the
/// client is stopped, `enqueued + dropped` is every event offered, and
/// `sent + lost + queued()` is `enqueued`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientStats {
    /// Events accepted into the queue.
    pub enqueued: u64,
    /// Events refused: queue full, by count or by bytes, or client stopped.
    pub dropped: u64,
    /// Events written to `tw-core`.
    pub sent: u64,
    /// Events not written although resent: the connection broke during the write, then again
    /// during the resend.
    pub lost: u64,
    /// Successful connections to `tw-core`, the first one included.
    pub connects: u64,
    /// Whether a connection is open now.
    pub connected: bool,
}

impl ClientStats {
    /// Events still waiting to be written: in the queue, or interrupted and waiting for the
    /// next connection.
    #[must_use]
    pub fn queued(&self) -> u64 {
        self.enqueued.saturating_sub(self.sent + self.lost)
    }
}

#[derive(Debug, Default)]
struct Shared {
    enqueued: AtomicU64,
    dropped: AtomicU64,
    sent: AtomicU64,
    lost: AtomicU64,
    connects: AtomicU64,
    connected: AtomicBool,
    queued_bytes: AtomicUsize,
    stop: AtomicBool,
    /// A handle on the open connection, so [`Client::stop`] can end a blocked write.
    current: Mutex<Option<UnixStream>>,
}

/// Adds one. Relaxed: these are statistics, exact but not ordered with other memory.
fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

impl Shared {
    fn stats(&self) -> ClientStats {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        ClientStats {
            enqueued: read(&self.enqueued),
            dropped: read(&self.dropped),
            sent: read(&self.sent),
            lost: read(&self.lost),
            connects: read(&self.connects),
            connected: self.connected.load(Ordering::Relaxed),
        }
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// The lock never guards an invariant a panic could break, so a poisoned one is used as is.
    fn current(&self) -> MutexGuard<'_, Option<UnixStream>> {
        self.current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Counts the events of one source that left the queue: written to `tw-core`, or lost. They
/// leave in the order they were offered, so the count tells which ones.
#[derive(Debug, Clone, Default)]
pub struct Settled(Arc<AtomicU64>);

impl Settled {
    /// How many events left the queue so far.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// What became of an event given to [`EventSender::offer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offer {
    /// It is in the queue, and [`Settled`] will count it.
    Queued,
    /// The queue is full: offer it again later.
    Full,
    /// It will never be accepted: the client stopped, or the event cannot be encoded.
    Refused,
}

/// A frame waiting to be written.
#[derive(Debug)]
struct Queued {
    frame: Vec<u8>,
    /// Told when the frame leaves the queue, if its source asked.
    settled: Option<Settled>,
}

impl Queued {
    fn settle(&self) {
        if let Some(Settled(count)) = &self.settled {
            count.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// Hands events to the client without ever waiting. Cheap to clone, one per source.
#[derive(Debug, Clone)]
pub struct EventSender {
    queue: SyncSender<Queued>,
    shared: Arc<Shared>,
    max_bytes: usize,
    /// `None` if nothing is sealed.
    sealing: Option<Arc<Mutex<Sealing>>>,
    /// Tells what comes before each event.
    before: Option<Arc<dyn Before>>,
}

/// What has to be told before an event.
pub trait Before: Send + Sync + std::fmt::Debug {
    /// The events that `tw-core` needs to understand `event`, if they were not told with this `connection`: it forgets when it starts again.
    fn before(&self, event: &Event, connection: u64) -> Vec<Event>;
}

impl EventSender {
    /// The same, that tells first what `before` says.
    #[must_use]
    pub fn after(self, before: Arc<dyn Before>) -> Self {
        Self {
            before: Some(before),
            ..self
        }
    }

    /// Tells what comes before `event`. What does not fit is no loss for a rule.
    fn tell_before(&self, event: &Event) {
        let Some(before) = &self.before else {
            return;
        };
        let connection = self.shared.connects.load(Ordering::Relaxed);
        for known in before.before(event, connection) {
            self.queue(&known, None);
        }
    }

    /// Queues `event` for `tw-core`; returns `false` if it was dropped (and counted) because the
    /// queue is full or the client stopped.
    pub fn send(&self, event: &Event) -> bool {
        self.tell_before(event);
        let queued = self.queue(&self.sealed(event), None) == Offer::Queued;
        if !queued {
            bump(&self.shared.dropped);
        }
        queued
    }

    /// How many times `tw-core` was reached so far: one more says that it started again, and lost what it does not write.
    #[must_use]
    pub fn connects(&self) -> u64 {
        self.shared.connects.load(Ordering::Relaxed)
    }

    /// Queues `event` for `tw-core`, and has `settled` count it once it leaves the queue. An
    /// event that is not queued is not counted as dropped: the source still has it.
    pub fn offer(&self, event: &Event, settled: &Settled) -> Offer {
        self.tell_before(event);
        self.queue(&self.sealed(event), Some(settled.clone()))
    }

    /// The event, with the seals of the files that it names and that were approved.
    fn sealed<'e>(&self, event: &'e Event) -> Cow<'e, Event> {
        let Some(sealing) = &self.sealing else {
            return Cow::Borrowed(event);
        };
        // Each change of it is whole, even if a thread panicked while holding the lock.
        let mut sealing = sealing.lock().unwrap_or_else(PoisonError::into_inner);
        let seals = sealing.of(event, Instant::now());
        if seals.is_empty() {
            return Cow::Borrowed(event);
        }
        Cow::Owned(Event {
            seals,
            ..event.clone()
        })
    }

    fn queue(&self, event: &Event, settled: Option<Settled>) -> Offer {
        let frame = match framing::encode_frame(event) {
            Ok(frame) => frame,
            Err(error) => {
                // Cannot happen for a valid event; reported rather than lost silently.
                tracing::warn!(%error, "refused an event that cannot be encoded");
                return Offer::Refused;
            }
        };
        let len = frame.len();
        // Reserve the bytes first, so concurrent senders cannot overshoot the budget together.
        let before = self.shared.queued_bytes.fetch_add(len, Ordering::SeqCst);
        let offer = if before.saturating_add(len) > self.max_bytes {
            Offer::Full
        } else {
            match self.queue.try_send(Queued { frame, settled }) {
                Ok(()) => Offer::Queued,
                Err(TrySendError::Full(_)) => Offer::Full,
                Err(TrySendError::Disconnected(_)) => Offer::Refused,
            }
        };
        if offer == Offer::Queued {
            bump(&self.shared.enqueued);
        } else {
            self.shared.queued_bytes.fetch_sub(len, Ordering::SeqCst);
        }
        offer
    }
}

/// The connection to `tw-core`, kept up by a writer thread. Stop it with [`Client::stop`];
/// dropping it stops it too.
#[derive(Debug)]
pub struct Client {
    sender: EventSender,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Client {
    /// Starts the writer thread, which connects at once and keeps reconnecting.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(config: ClientConfig) -> io::Result<Self> {
        let (queue, frames) = mpsc::sync_channel(config.queue_events.get());
        let shared = Arc::new(Shared::default());
        let sender = EventSender {
            queue,
            shared: Arc::clone(&shared),
            max_bytes: config.queue_bytes.get(),
            sealing: config
                .approvals
                .clone()
                .map(|path| Arc::new(Mutex::new(Sealing::new(path)))),
            before: None,
        };
        let writer = Writer {
            config,
            frames,
            shared: Arc::clone(&shared),
            interrupted: None,
        };
        let thread = thread::Builder::new()
            .name("tw-sensor-writer".to_owned())
            .spawn(move || writer.run())?;
        Ok(Self {
            sender,
            shared,
            thread: Some(thread),
        })
    }

    /// A sender for a source.
    #[must_use]
    pub fn sender(&self) -> EventSender {
        self.sender.clone()
    }

    /// The counters so far.
    #[must_use]
    pub fn stats(&self) -> ClientStats {
        self.shared.stats()
    }

    /// Stops the writer, even if blocked on a slow `tw-core`, and returns the final counters.
    /// Events still queued are not written; [`ClientStats::queued`] counts them.
    pub fn stop(mut self) -> ClientStats {
        self.shut_down();
        self.shared.stats()
    }

    fn shut_down(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(stream) = self.shared.current().as_ref() {
            // Ends a write blocked on a full socket buffer.
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                tracing::error!("the sensor writer thread panicked");
            }
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.shut_down();
    }
}

/// Why the writer left a connection.
enum Outcome {
    Stopped,
    Broken,
}

struct Writer {
    config: ClientConfig,
    frames: Receiver<Queued>,
    shared: Arc<Shared>,
    /// The frame a broken connection interrupted, written first on the next one.
    interrupted: Option<Interrupted>,
}

/// A frame whose write a broken connection interrupted.
struct Interrupted {
    queued: Queued,
    /// How many times it was resent already.
    resends: u8,
}

impl Writer {
    fn run(mut self) {
        let mut backoff = self.config.backoff_min;
        let mut outage_reported = false;
        while !self.shared.stopping() {
            let stream = match self.connect() {
                Ok(stream) => stream,
                Err(error) => {
                    if !outage_reported {
                        tracing::warn!(
                            path = %self.config.socket.display(),
                            %error,
                            "cannot reach tw-core; retrying"
                        );
                        outage_reported = true;
                    }
                    self.sleep(backoff);
                    backoff = backoff.saturating_mul(2).min(self.config.backoff_max);
                    continue;
                }
            };
            backoff = self.config.backoff_min;
            outage_reported = false;
            bump(&self.shared.connects);
            self.shared.connected.store(true, Ordering::Relaxed);
            tracing::info!(path = %self.config.socket.display(), "connected to tw-core");

            let outcome = self.pump(&stream);
            self.shared.connected.store(false, Ordering::Relaxed);
            *self.shared.current() = None;
            if matches!(outcome, Outcome::Broken) && !self.shared.stopping() {
                tracing::warn!("lost the connection to tw-core; reconnecting");
            }
        }
    }

    fn connect(&self) -> io::Result<UnixStream> {
        let mut stream = UnixStream::connect(&self.config.socket)?;
        // Published before the stop check below, so stop() either sees the stream to shut it
        // down, or this thread sees the stop flag before it can block on a write.
        *self.shared.current() = Some(stream.try_clone()?);
        if self.shared.stopping() {
            return Err(io::Error::other("stopping"));
        }
        framing::write_preamble(&mut stream)?;
        Ok(stream)
    }

    /// Writes queued frames until the connection breaks or the client stops.
    fn pump(&mut self, stream: &UnixStream) -> Outcome {
        // First the frame the last connection interrupted, so the order is kept.
        if let Some(Interrupted { queued, resends }) = self.interrupted.take() {
            let mut writer = stream;
            if !deliver(
                &self.shared,
                &mut self.interrupted,
                &mut writer,
                queued,
                resends,
            ) {
                return Outcome::Broken;
            }
        }
        loop {
            if self.shared.stopping() {
                return Outcome::Stopped;
            }
            match self.frames.recv_timeout(IDLE_CHECK) {
                Ok(queued) => {
                    self.shared
                        .queued_bytes
                        .fetch_sub(queued.frame.len(), Ordering::SeqCst);
                    // On Windows, a write to a connection that tw-core closes succeeds, and is lost.
                    if cfg!(windows) && peer_closed(stream) {
                        self.interrupted = Some(Interrupted { queued, resends: 0 });
                        return Outcome::Broken;
                    }
                    let mut writer = stream;
                    if !deliver(&self.shared, &mut self.interrupted, &mut writer, queued, 0) {
                        return Outcome::Broken;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    if peer_closed(stream) {
                        return Outcome::Broken;
                    }
                }
                // The client holds a sender until it stops, so this only happens on the way out.
                Err(RecvTimeoutError::Disconnected) => return Outcome::Stopped,
            }
        }
    }

    /// Sleeps for `duration`, waking early if the client stops.
    fn sleep(&self, duration: Duration) {
        let deadline = Instant::now() + duration;
        while !self.shared.stopping() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            thread::sleep(left.min(STOP_CHECK));
        }
    }
}

/// Writes `queued`, which was resent `resends` times already, and returns whether it was written.
/// On failure it is kept in `interrupted` for the next connection, or counted as lost once it
/// was resent [`MAX_RESENDS`] times.
fn deliver(
    shared: &Shared,
    interrupted: &mut Option<Interrupted>,
    writer: &mut impl Write,
    queued: Queued,
    resends: u8,
) -> bool {
    match writer.write_all(&queued.frame) {
        Ok(()) => {
            bump(&shared.sent);
            queued.settle();
            true
        }
        Err(error) if resends >= MAX_RESENDS => {
            bump(&shared.lost);
            // Settled too: a frame tw-core keeps refusing must not hold its source back.
            queued.settle();
            tracing::warn!(%error, "a frame was lost: its resend failed too");
            false
        }
        Err(error) => {
            tracing::debug!(%error, "a frame was interrupted; it is resent on the next connection");
            *interrupted = Some(Interrupted {
                queued,
                resends: resends + 1,
            });
            false
        }
    }
}

/// Whether `tw-core` closed the connection. It never sends anything, so readable means closed;
/// the check does not wait.
fn peer_closed(mut stream: &UnixStream) -> bool {
    // Nothing else uses the stream meanwhile: this thread is the one that writes.
    if stream.set_nonblocking(true).is_err() {
        return true;
    }
    let read = io::Read::read(&mut stream, &mut [0_u8; 1]);
    let waits_again = stream.set_nonblocking(false).is_ok();
    let quiet = matches!(
        read.map_err(|error| error.kind()),
        Err(io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted)
    );
    // Otherwise: the end of the stream, an error, or bytes tw-core should never send.
    !(quiet && waits_again)
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};

    use super::{Interrupted, Queued, Settled, Shared, deliver};

    /// A connection that always breaks.
    struct Broken;

    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn queued(frame: &[u8]) -> (Queued, Settled) {
        let settled = Settled::default();
        let queued = Queued {
            frame: frame.to_vec(),
            settled: Some(settled.clone()),
        };
        (queued, settled)
    }

    #[test]
    fn an_interrupted_frame_is_kept_then_lost_if_its_resend_fails_too() {
        let shared = Shared::default();
        let mut interrupted = None;
        let (frame, settled) = queued(&[1, 2]);
        assert!(!deliver(&shared, &mut interrupted, &mut Broken, frame, 0));
        let Some(Interrupted { queued, resends }) = interrupted.take() else {
            panic!("the frame must be kept for the next connection");
        };
        assert_eq!((queued.frame.as_slice(), resends), (&[1_u8, 2][..], 1));
        assert_eq!((shared.stats().lost, settled.count()), (0, 0));

        assert!(!deliver(
            &shared,
            &mut interrupted,
            &mut Broken,
            queued,
            resends
        ));
        assert!(interrupted.is_none(), "resent once only");
        assert_eq!((shared.stats().lost, shared.stats().sent), (1, 0));
        assert_eq!(settled.count(), 1, "its source does not wait for it");
    }

    #[test]
    fn a_resend_that_succeeds_counts_as_sent() {
        let shared = Shared::default();
        let mut interrupted = None;
        let mut written = Vec::new();
        let (frame, settled) = queued(&[7]);
        assert!(deliver(&shared, &mut interrupted, &mut written, frame, 1));
        assert_eq!(written, [7]);
        assert_eq!((shared.stats().sent, shared.stats().lost), (1, 0));
        assert_eq!(settled.count(), 1);
        assert!(interrupted.is_none());
    }
}
