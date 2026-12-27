//! Authentication events (TW-IDN-001), parsed from the log records the sensor forwards unread
//! (ADR 0011, ADR 0014).
//!
//! A record goes through three steps, each of which can stop it:
//!
//! 1. `record` reads the journald record: its JSON, and the fields journald sets itself.
//! 2. `trust` decides which program wrote it. The text of a message proves nothing: only a
//!    few programs are believed, and only on the path they normally log through.
//! 3. `sshd` or `pam` reads the message. An attacker chooses part of it, the username above
//!    all, so each looks for what the attacker cannot place.
//!
//! What stops a record is counted, never an error: a hostile record must not stop the next one.

mod pam;
mod record;
mod sshd;
mod trust;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use tw_schema::{
    Action, AuthenticationTarget, Body, Event, EventId, Keyword, Outcome, Process, Remote, Source,
    Target, UserName,
};

use record::Record;
use trust::Program;

/// The source of the events this module builds.
pub const SOURCE: &str = "tw-core.auth";

/// What the parser did with the records it was given, since it started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthCounts {
    /// Authentication events built.
    pub events: u64,
    /// Records of a trusted program that are not about an attempt.
    pub ignored: u64,
    /// Records of a program that is not trusted to report attempts.
    pub untrusted: u64,
    /// Records that are not what journald writes, or that miss a field.
    pub malformed: u64,
}

/// An attempt read from a message.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Attempt {
    service: Keyword,
    outcome: Outcome,
    user: UserName,
    method: Option<Keyword>,
    source: Option<Remote>,
    /// How many attempts the message reports.
    times: u32,
}

impl Attempt {
    fn is_by(&self, method: &str) -> bool {
        self.method.as_ref().is_some_and(|m| m.as_str() == method)
    }
}

/// Turns log events into authentication events. Clones share their state.
#[derive(Debug, Clone, Default)]
pub struct Parser {
    counters: Arc<Counters>,
    /// The `sshd` processes that reported a failure of PAM, and may report it a second time.
    told_by_pam: Arc<Mutex<VecDeque<u32>>>,
}

/// Most processes remembered in [`Parser::told_by_pam`]: the second report comes at once, so only
/// as many as there are attempts at the same instant. Past that, one attempt may count twice.
const MAX_TOLD_BY_PAM: usize = 256;

#[derive(Debug, Default)]
struct Counters {
    events: AtomicU64,
    ignored: AtomicU64,
    untrusted: AtomicU64,
    malformed: AtomicU64,
}

impl Parser {
    /// The counters so far.
    #[must_use]
    pub fn counts(&self) -> AuthCounts {
        // Relaxed: statistics, exact but not ordered with other memory.
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        AuthCounts {
            events: read(&self.counters.events),
            ignored: read(&self.counters.ignored),
            untrusted: read(&self.counters.untrusted),
            malformed: read(&self.counters.malformed),
        }
    }

    /// The authentication events `event` reports: none unless it is a log event about an
    /// attempt, one per attempt otherwise.
    #[must_use]
    pub fn parse(&self, event: &Event) -> Vec<Event> {
        let Body::Log(log) = &event.body else {
            return Vec::new();
        };
        let (counter, count, events) = match self.read(log.record().as_bytes(), event) {
            Ok(events) => (&self.counters.events, events.len() as u64, events),
            Err(stopped) => {
                let counter = match stopped {
                    Stopped::Ignored => &self.counters.ignored,
                    Stopped::Untrusted => &self.counters.untrusted,
                    Stopped::Malformed => &self.counters.malformed,
                };
                (counter, 1, Vec::new())
            }
        };
        counter.fetch_add(count, Ordering::Relaxed);
        events
    }

    fn read(&self, record: &[u8], log: &Event) -> Result<Vec<Event>, Stopped> {
        let record = Record::from_json(record).ok_or(Stopped::Malformed)?;
        let program = trust::program(&record).ok_or(Stopped::Untrusted)?;
        let attempt = match program {
            Program::Sshd => self.sshd(&record),
            Program::Pam(services) => pam::attempt(&record.message, services),
        }
        .ok_or(Stopped::Ignored)?;
        build(record, attempt, log)
    }

    /// `sshd` tells of a password refused by PAM in one way or another, or in both, depending on
    /// the account and on how many failed before: each attempt must count, and only once.
    fn sshd(&self, record: &Record) -> Option<Attempt> {
        // The list is valid at any time, even if a thread panicked while it held it.
        let told = || {
            self.told_by_pam
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        };
        if let Some(attempt) = sshd::refused_by_pam(&record.message) {
            let mut told = told();
            if told.len() >= MAX_TOLD_BY_PAM {
                told.pop_front();
            }
            told.push_back(record.pid);
            return Some(attempt);
        }
        let attempt = sshd::attempt(&record.message)?;
        if attempt.outcome == Outcome::Failure && attempt.is_by(sshd::PAM_METHOD) {
            let mut told = told();
            if let Some(at) = told.iter().position(|pid| *pid == record.pid) {
                told.remove(at);
                return None;
            }
        }
        Some(attempt)
    }
}

/// Why a record gave no event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stopped {
    Ignored,
    Untrusted,
    Malformed,
}

/// The events of `attempt`, which `record` reports and `log` holds.
fn build(record: Record, attempt: Attempt, log: &Event) -> Result<Vec<Event>, Stopped> {
    let body = Body::Act {
        actor: Process {
            pid: record.pid,
            // journald does not record it.
            ppid: None,
            uid: record.uid,
            exe: record.exe,
        },
        target: Target::Authentication(AuthenticationTarget {
            service: attempt.service,
            outcome: attempt.outcome,
            user: attempt.user,
            method: attempt.method,
            source: attempt.source,
        }),
    };
    // Both are constants: they always fit their types.
    let (Ok(source), Ok(action)) = (Source::new(SOURCE), Action::new("login")) else {
        return Err(Stopped::Malformed);
    };
    let event = |_| Event {
        id: EventId::generate(),
        time: record.time,
        host: log.host.clone(),
        source: source.clone(),
        action: action.clone(),
        body: body.clone(),
        container: None,
        caused_by: Some(log.id),
        seals: Vec::new(),
    };
    Ok((0..attempt.times).map(event).collect())
}

#[cfg(test)]
mod tests;
