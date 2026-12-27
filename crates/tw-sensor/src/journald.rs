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

use crate::client::EventSender;
use crate::forward::Forwarder;
use crate::lines::Next;
use crate::store::Store;
use child::Reader;
use cursor::Cursor;

/// The `source` of every event of this module.
pub const SOURCE: &str = "tw-sensor.journald";

/// The `action` of every event of this module.
pub const ACTION: &str = "record";

/// The fields `tw-core` needs. `journalctl` adds the cursor and the times.
const FIELDS: &str = "MESSAGE,_EXE,_PID,_UID,_TRANSPORT";

/// Longest wait before looking again at the stop flag, the queue and the cursor.
const TICK: Duration = Duration::from_millis(100);

/// Longest a question to `journalctl` may take.
const PROBE_DEADLINE: Duration = Duration::from_secs(30);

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
            position: cursor::load(&store),
            config,
            labels,
            out: Forwarder::new(sender, Arc::clone(&stop), move |cursor| {
                cursor::save(&store, cursor)
            }),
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
            seals: Vec::new(),
        }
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
    labels: Labels,
    out: Forwarder<Cursor>,
    /// The last record read: where a new `journalctl` starts.
    position: Option<Cursor>,
}

impl Follower {
    fn run(mut self) {
        let mut wait = self.config.restart_min;
        while !self.out.stopping() {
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
            self.out.sleep(wait);
            wait = wait.saturating_mul(2).min(self.config.restart_max);
        }
        self.out.finish();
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
            if self.out.stopping() {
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
            self.out.look();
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
                    self.out.reached(end.clone());
                    self.out.save();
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
            if self.out.stopping() {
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

    /// Sends a record; returns `false` if the source stopped first.
    fn forward(&mut self, line: Vec<u8>, cursor: Option<Cursor>) -> bool {
        if cursor.is_some() {
            self.position.clone_from(&cursor);
        }
        self.out.forward(&self.labels.event(line), cursor)
    }
}

/// The answer to [`Follower::probe`].
enum Probe {
    Record(Vec<u8>),
    Empty,
    Stopped,
}
