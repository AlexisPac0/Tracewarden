//! Web requests (TW-SVC-001, TW-SVC-002), read from the access logs the sensor forwards by the block
//! (ADR 0018).
//!
//! Each line goes through five steps:
//!
//! 1. `line` reads it: who, when, what, and the answer. A client wrote most of it, so each part is
//!    looked for where the client cannot write.
//! 2. `plain` undoes the ways a request can be spelled, and `signs` says what it looks like.
//! 3. `fallback` tells a file that was served from the page a site gives for anything.
//! 4. A request that was answered and looks like nothing is counted, and forgotten.
//! 5. `budget` holds back what is too much for one minute: an attacker chooses how many requests
//!    there are, not how much Tracewarden writes.

mod budget;
mod fallback;
mod line;
mod plain;
mod signs;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use tw_schema::{
    Action, Body, Event, EventId, FilePath, Remote, RequestUri, Source, UserAgent, WebRequest,
};

use budget::Budget;
use fallback::Fallbacks;
use line::Line;
use plain::Plain;

/// The source of the events this module builds.
pub const SOURCE: &str = "tw-core.web";

/// What was read of the access logs, since `tw-core` started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct WebCounts {
    /// Requests read, whatever became of them.
    pub requests: u64,
    /// Those kept as events: refused, or looking like an attack.
    pub events: u64,
    /// Those that would have been, past the budget of their minute.
    pub held_back: u64,
    /// Lines that are not of a known format.
    pub unreadable: u64,
}

/// Turns blocks of lines into web request events. Clones share their state.
#[derive(Debug, Clone, Default)]
pub struct Parser {
    counters: Arc<Counters>,
    state: Arc<Mutex<State>>,
}

/// What is remembered from one line to the next.
#[derive(Debug, Default)]
struct State {
    budget: Budget,
    fallbacks: Fallbacks,
}

#[derive(Debug, Default)]
struct Counters {
    requests: AtomicU64,
    events: AtomicU64,
    held_back: AtomicU64,
    unreadable: AtomicU64,
}

impl Parser {
    /// The counters so far.
    #[must_use]
    pub fn counts(&self) -> WebCounts {
        // Relaxed: statistics, exact but not ordered with other memory.
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        WebCounts {
            requests: read(&self.counters.requests),
            events: read(&self.counters.events),
            held_back: read(&self.counters.held_back),
            unreadable: read(&self.counters.unreadable),
        }
    }

    /// The events of `event`, if it holds lines of an access log: `None` if it does not.
    #[must_use]
    pub fn parse(&self, event: &Event) -> Option<Vec<Event>> {
        let Body::Log(record) = &event.body else {
            return None;
        };
        let log = record.log()?;
        // Both are constants: they always fit their types.
        let (Ok(source), Ok(action)) = (Source::new(SOURCE), Action::new("request")) else {
            return None;
        };
        let mut counts = WebCounts::default();
        let mut events = Vec::new();
        // The state is valid at any time, even if a thread panicked while it held it.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let lines = record.record().as_bytes().split(|byte| *byte == b'\n');
        for line in lines.filter(|line| !line.is_empty()) {
            let Some(line) = Line::read(line) else {
                counts.unreadable += 1;
                continue;
            };
            counts.requests += 1;
            let time = line.time;
            let Some(request) = request(line, log, &mut state.fallbacks) else {
                continue;
            };
            if !state.budget.takes(&request, time) {
                counts.held_back += 1;
                continue;
            }
            events.push(Event {
                id: EventId::generate(),
                time,
                host: event.host.clone(),
                source: source.clone(),
                action: action.clone(),
                body: Body::WebRequest(request),
                container: None,
                // The lines themselves are not kept (ADR 0018).
                caused_by: None,
                seals: Vec::new(),
            });
        }
        drop(state);
        let add = |counter: &AtomicU64, count| counter.fetch_add(count, Ordering::Relaxed);
        add(&self.counters.requests, counts.requests);
        add(&self.counters.events, events.len() as u64);
        add(&self.counters.held_back, counts.held_back);
        add(&self.counters.unreadable, counts.unreadable);
        Some(events)
    }
}

/// The request of `line` if it matters: it was refused, or looks like an attack.
fn request(line: Line, log: &FilePath, fallbacks: &mut Fallbacks) -> Option<WebRequest> {
    let (verb, uri) = line.verb_and_uri();
    let plain = Plain::of(uri);
    let sign = signs::sign(&signs::Request {
        verb: verb.as_ref(),
        uri: &plain,
        status: line.status,
        referrer: &line.referrer,
        user_agent: &line.user_agent,
    });
    let is_served = matches!(line.status, 200 | 206);
    let is_fallback = is_served
        && line
            .size
            .is_some_and(|size| fallbacks.is_one(log, &plain, sign, size));
    if sign.is_none() && !is_refused(line.status) {
        return None;
    }
    Some(WebRequest {
        log: log.clone(),
        source: Remote::new(line.ip, None),
        uri: RequestUri::truncating(uri),
        verb,
        status: line.status,
        size: line.size,
        user_agent: (!line.user_agent.is_empty()).then(|| UserAgent::truncating(line.user_agent)),
        sign,
        is_fallback,
    })
}

/// Whether the server said no, or failed. Many of these from one address are someone looking for a
/// way in.
fn is_refused(status: u16) -> bool {
    matches!(status, 400 | 401 | 403 | 404 | 405 | 429 | 500..=599)
}

#[cfg(test)]
mod tests;
