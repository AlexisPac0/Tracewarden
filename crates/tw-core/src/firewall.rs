//! Who turned the firewall off (TW-NET-028), or let everyone in (TW-NET-029, ADR 0054).
//!
//! The same thing is told by several: on Linux, the command that did it, then the sensor, which sees half a minute later that the firewall is off; on Windows, its log
//! once for each kind of network, then the sensor. Only the first is published: it is the one that says who.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tw_os::firewall;
use tw_schema::{
    Action, Body, CommandLine, Event, EventId, Process, ProcessTarget, Source, SystemChange,
    SystemName, Target, Trace,
};

/// The source of the events this module builds.
pub const SOURCE: &str = "tw-core.firewall";

/// The sources it reads: `tw_sensor::exec`, and `tw_sensor::firewall`.
const STARTS: &str = "ebpf.exec";
const SEEN: &str = "scan.firewall";

/// How long what is told again is still the same thing.
const SAME: Duration = Duration::from_secs(120);

#[derive(Debug, Default)]
struct State {
    told: HashMap<Trace, Instant>,
    /// The last command that asked for it without the rights to: systemd asks for the password, and does it or not.
    asked: Option<(Instant, EventId, SystemChange)>,
}

/// Reads the commands, and leaves out what was told. Clones share their state.
#[derive(Debug, Clone, Default)]
pub struct Parser(Arc<Mutex<State>>);

impl Parser {
    /// What the program that starts in `event` does to the firewall.
    #[must_use]
    pub fn parse(&self, event: &Event, now: Instant) -> Option<Event> {
        let Body::Act {
            actor,
            target: Target::Process(started),
        } = &event.body
        else {
            return None;
        };
        // What systemd runs to stop a service, as each time the machine stops. And a container has a firewall of its own.
        let is_ours = event.source.as_str() == STARTS
            && !started.start.own_network
            && !actor.exe.as_str().starts_with("/usr/lib/systemd/");
        let change = is_ours.then(|| change(actor, started)).flatten()?;
        if started.start.uid != Some(0) {
            let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            state.asked = Some((now, event.id, change));
            return None;
        }
        Some(Event {
            id: EventId::generate(),
            time: event.time,
            host: event.host.clone(),
            // Constants, which always fit.
            source: Source::new(SOURCE).ok()?,
            action: Action::new("system").ok()?,
            body: Body::System(change),
            container: None,
            caused_by: Some(event.id),
            seals: event.seals.clone(),
        })
    }

    /// Whether `event` is to be published: not if it tells again what was told of the firewall a moment ago. What the sensor saw is completed with the command that
    /// asked for it.
    #[must_use]
    pub fn settle(&self, event: &mut Event, now: Instant) -> bool {
        let Body::System(change) = &mut event.body else {
            return true;
        };
        if !matches!(change.what, Trace::FirewallOff | Trace::FirewallWeakened) {
            return true;
        }
        let is_recent = |at: Instant| now.saturating_duration_since(at) < SAME;
        // It is whole at any time, even if a thread panicked while it held it.
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.told.get(&change.what).copied().is_some_and(is_recent) {
            return false;
        }
        state.told.insert(change.what, now);
        if event.source.as_str() == SEEN {
            let asked = state.asked.take();
            if let Some((_, id, asked)) =
                asked.filter(|(at, _, asked)| is_recent(*at) && asked.what == change.what)
            {
                *change = asked;
                event.caused_by = Some(id);
            }
        }
        true
    }
}

fn change(actor: &Process, started: &ProcessTarget) -> Option<SystemChange> {
    let argv: Vec<&str> = started
        .argv
        .args()
        .iter()
        .map(|word| word.as_str())
        .collect();
    let (what, name) = firewall::change(&argv)?;
    Some(SystemChange {
        what,
        name: Some(SystemName::truncating(name)),
        // Who asked for it says more than `systemctl`, which the command names.
        exe: Some(actor.exe.clone()),
        pid: None,
        command: Some(CommandLine::truncating(argv.join(" "))),
        user: None,
        is_suspicious: true,
    })
}

#[cfg(test)]
mod tests;
