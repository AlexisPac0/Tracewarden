//! Who put something between this machine and the web, and whom a new certificate speaks for (TW-NET-032 to TW-NET-035, ADR 0060).
//!
//! `tw-sensor` sees what came to stand there, up to ten seconds later. The command that did it was seen before: here, one completes the other. What a desktop is told to
//! use as a proxy is in no file that the sensor reads: then the command is all there is.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tw_os::{base64, certificate, detour};
use tw_schema::{
    Action, Body, CommandLine, Event, EventId, FilePath, Source, SystemChange, SystemName, Target,
    Trace,
};

/// The source of the events this module builds.
pub const SOURCE: &str = "tw-core.detour";

/// The sources it reads: `tw_sensor::detour`, and the starts of programs on both systems.
const SEEN: &str = "scan.detour";
const STARTS: [&str; 2] = ["ebpf.exec", crate::winlog::SOURCE];

/// How long after a command what the sensor sees is its doing.
const SAME: Duration = Duration::from_secs(120);

/// Most commands remembered.
const MOST: usize = 32;

#[derive(Debug)]
struct Command {
    at: Instant,
    what: Trace,
    id: EventId,
    /// Who asked for it, and what.
    exe: FilePath,
    text: String,
}

/// Remembers the commands that change something there. Clones share what they know.
#[derive(Debug, Clone, Default)]
pub struct Parser(Arc<Mutex<VecDeque<Command>>>);

impl Parser {
    /// Remembers the program that starts in `event`, if it changes something there; the event to tell, if nobody else will see it.
    #[must_use]
    pub fn hear(&self, event: &Event, now: Instant) -> Option<Event> {
        let Body::Act {
            actor,
            target: Target::Process(started),
        } = &event.body
        else {
            return None;
        };
        // What a container trusts is its own business.
        if !STARTS.contains(&event.source.as_str()) || started.start.own_network {
            return None;
        }
        let argv: Vec<&str> = started
            .argv
            .args()
            .iter()
            .map(|word| word.as_str())
            .collect();
        let asked = detour::asked(&argv, None)?;
        let text = argv.join(" ");
        if let Some(found) = asked.whole {
            let change = SystemChange {
                what: found.what,
                name: Some(SystemName::truncating(found.name)),
                exe: Some(actor.exe.clone()),
                pid: None,
                command: Some(CommandLine::truncating(text)),
                user: None,
                is_suspicious: found.is_suspicious,
            };
            return Some(Event {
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
            });
        }
        // It is whole at any time, even if a thread panicked while it held it.
        let mut commands = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if commands.len() >= MOST {
            commands.pop_front();
        }
        commands.push_back(Command {
            at: now,
            what: asked.what,
            id: event.id,
            exe: actor.exe.clone(),
            text,
        });
        None
    }

    /// Completes what the sensor saw: whom a certificate speaks for, and the command that did it.
    pub fn complete(&self, event: &mut Event, now: Instant) {
        if event.source.as_str() != SEEN {
            return;
        }
        let Body::System(change) = &mut event.body else {
            return;
        };
        if change.what == Trace::CertificateTrusted {
            read(change);
        }
        let clue = clue(change);
        // Of a proxy and a server of names, what they are is in the command that sets them: any other did something else.
        let is_needed = matches!(change.what, Trace::ProxySet | Trace::DnsSet);
        let commands = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut lately = commands.iter().rev().filter(|command| {
            command.what == change.what && now.saturating_duration_since(command.at) < SAME
        });
        let last = lately.clone().next().filter(|_| !is_needed);
        let named =
            clue.and_then(|clue| lately.find(|command| command.text.contains(clue.as_str())));
        let command = named.or(last);
        if let Some(command) = command {
            change.exe = Some(command.exe.clone());
            event.caused_by = Some(command.id);
            // Where a site is sent says more than who wrote it.
            if change.what != Trace::SiteDiverted {
                change.command = Some(CommandLine::truncating(command.text.as_str()));
            }
        }
    }
}

/// What is likely to be in the command that did it: the first name, or the folder that a certificate was put in.
fn clue(change: &SystemChange) -> Option<String> {
    if change.what == Trace::CertificateTrusted {
        let place = change.command.as_ref()?.text().as_str()?;
        return place.rsplit_once('/').map(|(folder, _)| folder.to_owned());
    }
    let names = change.name.as_ref()?.text().as_str()?;
    names.split(", ").next().map(str::to_owned)
}

/// Reads the certificate that the sensor sent. Its place, or its number, takes the place of its bytes.
fn read(change: &mut SystemChange) {
    let bytes = change
        .command
        .take()
        .and_then(|command| base64::decode(command.text().as_str()?));
    let read = bytes.and_then(|bytes| certificate::read(&bytes));
    let place = change.name.take();
    change.command = place
        .as_ref()
        .map(|place| CommandLine::truncating(place.text().as_bytes()));
    // One that cannot be read may do anything.
    change.is_suspicious &= read.as_ref().is_none_or(|read| read.vouches);
    change.name = read.map(|read| SystemName::truncating(read.name)).or(place);
}

#[cfg(test)]
mod tests;
