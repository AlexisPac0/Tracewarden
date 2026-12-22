//! The journald source: forwards the records of the programs that check logins (ADR 0014).
//!
//! `journalctl` runs as a child process and writes one JSON record per line. Each line goes to
//! `tw-core` in a log event, unread but for its cursor, the name journald gives to a place in
//! the journal.
//!
//! **Nothing is skipped in silence.**
//!
//! - The cursor of the last record that left the queue is kept on disk. After a restart, reading
//!   resumes there, and what happened meanwhile is still seen.
//! - When the queue is full, the source stops reading and waits: the journal is a better buffer
//!   than this process's memory.
//! - The first run starts at the end of the journal. It writes down that place at once, so a stop
//!   before the first record leaves no gap.
//!
//! After a crash, the records of the last second may be read twice: a duplicate is better than a
//! gap.

mod child;
mod cursor;

use std::collections::VecDeque;
use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::process::ExitStatus;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tw_schema::{
    AUTH_PROGRAMS, Action, Body, Event, EventId, Hostname, LogRecord, Source, Timestamp,
    ValidationError,
};

use crate::client::{EventSender, Offer, Settled};
use child::{Next, Reader};
use cursor::Cursor;
pub use cursor::{Store, StoreError};

/// The `source` of every event of this module.
pub const SOURCE: &str = "tw-sensor.journald";

/// The `action` of every event of this module.
pub const ACTION: &str = "record";

/// Where the cursor is kept by default. Not inside `/var/lib/tracewarden`: that directory belongs
/// to the unprivileged `tw-core`, which could swap a directory in it for a link and have root
/// write elsewhere.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/tracewarden-sensor";

/// The fields `tw-core` needs. `journalctl` adds the cursor and the times.
const FIELDS: &str = "MESSAGE,_EXE,_PID,_UID,_TRANSPORT";

/// Most records handed to the queue and not settled yet: a quarter of the queue's default size,
/// so a flood of attempts leaves room for the other sources.
const MAX_IN_FLIGHT: usize = 256;

/// Longest wait before looking again at the stop flag, the queue and the cursor.
const TICK: Duration = Duration::from_millis(100);

/// Wait before offering an event again to a full queue.
const FULL_QUEUE_WAIT: Duration = Duration::from_millis(20);

/// Least time between two writes of the cursor while records flow.
const SAVE_INTERVAL: Duration = Duration::from_secs(1);

/// Longest a question to `journalctl` may take.
const PROBE_DEADLINE: Duration = Duration::from_secs(30);

/// How long a stop waits for the queue to be written, so fewer records are read twice.
const STOP_GRACE: Duration = Duration::from_millis(500);

/// Settings of [`Journald`]. Start from [`JournaldConfig::default`] and change what you need.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct JournaldConfig {
    /// The program to run (default `/usr/bin/journalctl`): a full path, never looked up.
    pub program: PathBuf,
    /// First wait before running it again once it stopped (default 1 s).
    pub restart_min: Duration,
    /// Longest wait before running it again (default 30 s).
    pub restart_max: Duration,
}

impl Default for JournaldConfig {
    fn default() -> Self {
        Self {
            program: PathBuf::from("/usr/bin/journalctl"),
            restart_min: Duration::from_secs(1),
            restart_max: Duration::from_secs(30),
        }
    }
}

/// The running source. Stop it with [`Journald::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct Journald {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Journald {
    /// Starts reading from a new thread, from the cursor in `store`.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(config: JournaldConfig, store: Store, sender: EventSender) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let labels = Labels::new().map_err(io::Error::other)?;
        let follower = Follower {
            position: store.load(),
            config,
            store,
            sender,
            labels,
            stop: Arc::clone(&stop),
            settled: Settled::default(),
            in_flight: InFlight::default(),
            unsaved: None,
            last_save: None,
            save_failed: false,
        };
        let thread = thread::Builder::new()
            .name("tw-sensor-journald".to_owned())
            .spawn(move || follower.run())?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    /// Stops reading, waits a moment for the records already queued, and writes the cursor.
    /// Call it before the client stops.
    pub fn stop(mut self) {
        self.shut_down();
    }

    fn shut_down(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                tracing::error!("the journald thread panicked");
            }
        }
    }
}

impl Drop for Journald {
    fn drop(&mut self) {
        self.shut_down();
    }
}

/// What every event of this source has in common.
#[derive(Debug)]
struct Labels {
    host: Hostname,
    source: Source,
    action: Action,
}

impl Labels {
    fn new() -> Result<Self, ValidationError> {
        Ok(Self {
            host: crate::host::this_host()?,
            source: Source::new(SOURCE)?,
            action: Action::new(ACTION)?,
        })
    }

    fn event(&self, line: Vec<u8>) -> Event {
        Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: self.source.clone(),
            action: self.action.clone(),
            body: Body::Log(LogRecord::truncating(line)),
            container: None,
            caused_by: None,
        }
    }
}

/// The cursors of the records in the queue, oldest first; `None` for a line without one.
#[derive(Debug, Default)]
struct InFlight {
    cursors: VecDeque<Option<Cursor>>,
    /// How many of this source's events left the queue, the last time it was asked.
    settled: u64,
}

impl InFlight {
    /// Forgets the records that left the queue, `settled` in all; returns the cursor of the last
    /// one that has one.
    fn settle(&mut self, settled: u64) -> Option<Cursor> {
        let mut last = None;
        while self.settled < settled {
            self.settled += 1;
            if let Some(Some(cursor)) = self.cursors.pop_front() {
                last = Some(cursor);
            }
        }
        last
    }
}

/// Where to start reading.
enum From {
    /// At this record, which was read already if it is still there.
    Cursor(Cursor),
    /// At the oldest record of the journal.
    Start,
}

/// Why reading stopped.
enum Outcome {
    /// The source is stopping.
    Stopped,
    /// `journalctl` ended on its own.
    Ended(ExitStatus),
}

struct Follower {
    config: JournaldConfig,
    store: Store,
    sender: EventSender,
    labels: Labels,
    stop: Arc<AtomicBool>,
    settled: Settled,
    in_flight: InFlight,
    /// The last record read: where a new `journalctl` starts.
    position: Option<Cursor>,
    /// The last record that left the queue, if it is not on disk yet.
    unsaved: Option<Cursor>,
    last_save: Option<Instant>,
    /// Whether the last write of the cursor failed, so the failure is reported once.
    save_failed: bool,
}

impl Follower {
    fn run(mut self) {
        let mut wait = self.config.restart_min;
        while !self.stopping() {
            let before = self.position.clone();
            match self.follow() {
                Ok(Outcome::Stopped) => break,
                Ok(Outcome::Ended(status)) => {
                    tracing::warn!(%status, "journalctl stopped; starting it again");
                }
                Err(error) => tracing::warn!(
                    %error,
                    program = %self.config.program.display(),
                    "cannot read the journal, logins are not watched; trying again"
                ),
            }
            // It got somewhere: whatever stopped it is new.
            if self.position != before {
                wait = self.config.restart_min;
            }
            self.sleep(wait);
            wait = wait.saturating_mul(2).min(self.config.restart_max);
        }
        let deadline = Instant::now() + STOP_GRACE;
        while !self.in_flight.cursors.is_empty() && Instant::now() < deadline {
            thread::sleep(FULL_QUEUE_WAIT);
            self.note_settled();
        }
        self.note_settled();
        self.save();
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Runs `journalctl` and forwards its records until it ends or the source stops.
    fn follow(&mut self) -> io::Result<Outcome> {
        let Some(from) = self.start_from()? else {
            return Ok(Outcome::Stopped);
        };
        let mut args: Vec<OsString> = vec![
            "--follow".into(),
            // Everything from there, not the last ten.
            "--lines=all".into(),
            format!("--output-fields={FIELDS}").into(),
        ];
        let mut already_read = None;
        if let From::Cursor(cursor) = from {
            // Not `--after-cursor`: up to systemd 255, it can skip a record when the one at the
            // cursor is filtered out or gone (ADR 0014).
            args.push(format!("--cursor={cursor}").into());
            already_read = Some(cursor);
        }
        args.push("_TRANSPORT=syslog".into());
        args.extend(
            AUTH_PROGRAMS
                .iter()
                .map(|program| format!("_EXE={program}").into()),
        );
        let mut journal = Reader::spawn(&self.config.program, args)?;
        tracing::info!("reading logins from journald");

        loop {
            if self.stopping() {
                return Ok(Outcome::Stopped);
            }
            match journal.next(TICK)? {
                Next::Line(line) => {
                    let cursor = Cursor::of_record(&line);
                    // Only the first record can be the one at the cursor.
                    let first = already_read.take();
                    if first.is_some() && first == cursor {
                        continue;
                    }
                    if !self.forward(line, cursor) {
                        return Ok(Outcome::Stopped);
                    }
                }
                Next::TooLong => tracing::warn!("journalctl wrote a line too long; skipped"),
                Next::Nothing => {}
                Next::End => return journal.finish().map(Outcome::Ended),
            }
            self.note_settled();
            self.save_from_time_to_time();
        }
    }

    /// Finds where to start; `None` if the source is stopping.
    fn start_from(&mut self) -> io::Result<Option<From>> {
        let Some(cursor) = self.position.clone() else {
            // The first run: from now on. The place is asked for, and written down, so that
            // nothing logged between two starts is missed.
            return Ok(match self.probe(None)? {
                Probe::Stopped => None,
                Probe::Empty => Some(From::Start),
                Probe::Record(line) => {
                    let end = Cursor::of_record(&line)
                        .ok_or_else(|| io::Error::other("journalctl wrote no cursor"))?;
                    self.position = Some(end.clone());
                    self.unsaved = Some(end.clone());
                    self.save();
                    Some(From::Cursor(end))
                }
            });
        };
        // A cursor journald does not know is placed by its time. When that is past the end, as
        // when the journal was lost and the clock stepped back, `journalctl --follow` shows
        // nothing until the clock gets there, and says nothing about it.
        Ok(match self.probe(Some(&cursor))? {
            Probe::Stopped => None,
            Probe::Record(_) => Some(From::Cursor(cursor)),
            Probe::Empty => {
                tracing::warn!(
                    "the journal ends before the last record read: it is another one, or the \
                     clock stepped back; reading it from its start"
                );
                Some(From::Start)
            }
        })
    }

    /// Asks for one record: the first from `cursor` on, or the last of the journal. Any program's,
    /// not only those that check logins.
    fn probe(&self, cursor: Option<&Cursor>) -> io::Result<Probe> {
        let mut args: Vec<OsString> = vec!["--lines=1".into(), "--output-fields=_PID".into()];
        if let Some(cursor) = cursor {
            args.push(format!("--cursor={cursor}").into());
        }
        let mut journal = Reader::spawn(&self.config.program, args)?;
        let deadline = Instant::now() + PROBE_DEADLINE;
        loop {
            if self.stopping() {
                return Ok(Probe::Stopped);
            }
            match journal.next(TICK)? {
                Next::Line(line) => return Ok(Probe::Record(line)),
                Next::TooLong => return Err(io::Error::other("journalctl wrote a line too long")),
                Next::Nothing if Instant::now() < deadline => {}
                Next::Nothing => return Err(io::ErrorKind::TimedOut.into()),
                Next::End => {
                    let status = journal.finish()?;
                    // Nothing because it failed is not nothing to read.
                    return if status.success() {
                        Ok(Probe::Empty)
                    } else {
                        Err(io::Error::other(format!("journalctl failed: {status}")))
                    };
                }
            }
        }
    }

    /// Puts a record in the queue, waiting for room; returns `false` if the source stopped first.
    fn forward(&mut self, line: Vec<u8>, cursor: Option<Cursor>) -> bool {
        let event = self.labels.event(line);
        loop {
            if self.stopping() {
                return false;
            }
            if self.in_flight.cursors.len() < MAX_IN_FLIGHT {
                match self.sender.offer(&event, &self.settled) {
                    Offer::Queued => break,
                    Offer::Full => {}
                    // The client stopped, or an event that cannot be encoded: it was reported,
                    // and offering it again would not help.
                    Offer::Refused => return true,
                }
            }
            thread::sleep(FULL_QUEUE_WAIT);
            self.note_settled();
            self.save_from_time_to_time();
        }
        if cursor.is_some() {
            self.position.clone_from(&cursor);
        }
        self.in_flight.cursors.push_back(cursor);
        true
    }

    fn note_settled(&mut self) {
        if let Some(cursor) = self.in_flight.settle(self.settled.count()) {
            self.unsaved = Some(cursor);
        }
    }

    fn save_from_time_to_time(&mut self) {
        if self
            .last_save
            .is_none_or(|last| last.elapsed() >= SAVE_INTERVAL)
        {
            self.save();
        }
    }

    /// Writes the cursor, if it changed. A failure is reported once, and tried again later:
    /// reading goes on, at worst some records are read again after a restart.
    fn save(&mut self) {
        let Some(cursor) = &self.unsaved else {
            return;
        };
        self.last_save = Some(Instant::now());
        match self.store.save(cursor) {
            Ok(()) => {
                self.unsaved = None;
                self.save_failed = false;
            }
            Err(error) => {
                if !self.save_failed {
                    tracing::error!(%error, "cannot write where reading the journal got to");
                }
                self.save_failed = true;
            }
        }
    }

    /// Sleeps for `duration`, waking early if the source stops.
    fn sleep(&mut self, duration: Duration) {
        let deadline = Instant::now() + duration;
        while !self.stopping() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            thread::sleep(left.min(FULL_QUEUE_WAIT));
            self.note_settled();
            self.save_from_time_to_time();
        }
    }
}

/// The answer to [`Follower::probe`].
enum Probe {
    Record(Vec<u8>),
    Empty,
    Stopped,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cursor_to_keep_is_the_last_one_that_left_the_queue() {
        let cursor = |name: &str| Cursor::new(name.to_owned());
        let mut in_flight = InFlight::default();
        assert_eq!(in_flight.settle(0), None);
        in_flight.cursors = [cursor("a"), cursor("b"), None, cursor("d")].into();
        assert_eq!(in_flight.settle(0), None, "nothing left the queue");
        assert_eq!(in_flight.settle(1), cursor("a"));
        assert_eq!(in_flight.settle(1), None, "nothing new");
        // The last record that left has no cursor: the one before it does.
        assert_eq!(in_flight.settle(3), cursor("b"));
        assert_eq!(in_flight.cursors.len(), 1);
        assert_eq!(in_flight.settle(4), cursor("d"));
    }
}
