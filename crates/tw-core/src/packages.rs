//! Packages of npm and of Python as they are installed (TW-SUP-001 and TW-SUP-004, ADR 0070), judged from the files that the sensor sends as they are.
//!
//! Two things are told: one that is on the public list of those that are malicious, if someone of this machine downloaded it ([ADR 0065]), and one that hides what it runs
//! when it is installed, which needs no list.
//!
//! [ADR 0065]: https://github.com/AlexisPac0/Tracewarden/blob/main/docs/adr/0065-malicious-packages.md

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use tw_os::packages::{self, Arrival, Known, List, Manifest, Registry};
use tw_os::skills::{Found, Piece};
use tw_schema::{
    Action, Body, Event, EventId, FilePath, PackageTarget, RawText, Source, Target, Trap,
};

use crate::gather::{Gathered, Gatherer};

/// The source of the events this module builds.
pub const SOURCE: &str = "tw-core.packages";

/// The source of those it reads: `tw_sensor::packages`.
const RAW: &str = "packages";

/// The `action` of the list, which the sensor sends as the files of a package.
const LIST: &str = "list";

/// Most bytes put together: those of the largest list, and a little.
const MAX_BYTES: usize = packages::MOST_BYTES as usize + 4096;

/// Most lists. Each person of this machine can have one.
const MAX_LISTS: usize = 8;

#[derive(Debug)]
struct State {
    parts: Gatherer,
    /// By the file that holds each.
    lists: BTreeMap<FilePath, Known>,
}

/// Turns the files of packages into events. Clones share their state.
#[derive(Debug, Clone)]
pub struct Parser(Arc<Mutex<State>>);

impl Default for Parser {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(State {
            parts: Gatherer::new(MAX_BYTES),
            lists: BTreeMap::new(),
        })))
    }
}

impl Parser {
    /// What `event` tells, if it is a part of a package or of a list: `None` if it is not.
    #[must_use]
    pub fn parse(&self, event: &Event) -> Option<Vec<Event>> {
        if event.source.as_str() != RAW {
            return None;
        }
        // It is whole at any time, even if a thread panicked while it held it.
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(mut whole) = state.parts.add(event) else {
            return Some(Vec::new());
        };
        if whole.about.action.as_str() == LIST {
            state.take_in(&mut whole);
            return Some(Vec::new());
        }
        Some(state.judge(whole).into_iter().collect())
    }
}

impl State {
    /// Keeps a list, in the place of the one that was in the same file.
    fn take_in(&mut self, whole: &mut Gathered) {
        let path = whole.path.clone();
        let text = whole.pieces().into_iter().next().map(|piece| piece.start);
        // Its owner removed it.
        let Some(text) = text.filter(|text| !text.is_empty()) else {
            self.lists.remove(&path);
            return;
        };
        let list = String::from_utf8(text)
            .map_err(|_| "it is not text".to_owned())
            .and_then(List::new);
        match list {
            Ok(list) if self.lists.len() < MAX_LISTS || self.lists.contains_key(&path) => {
                tracing::info!(names = list.names(), made = %list.made(), "a list of malicious packages is used");
                self.lists.insert(path, Known::new(&list));
            }
            Ok(_) => {
                tracing::warn!("there are too many lists of malicious packages: one is not used")
            }
            Err(why) => {
                tracing::warn!(path = %path.as_str().escape_debug(), why, "this list of malicious packages cannot be used");
            }
        }
    }

    /// What to tell of a package that was just installed.
    fn judge(&self, mut whole: Gathered) -> Option<Event> {
        let pieces = whole.pieces();
        let is_known = |registry, name: &str, version: &str| {
            self.lists
                .values()
                .any(|list| list.has(registry, name, version))
        };
        let (name, found) = match Arrival::of(whole.path.as_str())? {
            Arrival::Npm(name) => {
                let manifest = pieces
                    .iter()
                    .find(|piece| piece.name == packages::MANIFEST)?;
                let manifest = Manifest::new(&manifest.start)?;
                let version = &manifest.version;
                let is_bad = is_known(Registry::Npm, &name, version)
                    // One that was asked for under another name.
                    || is_known(Registry::Npm, &manifest.name, version);
                let found = if is_bad {
                    Some(listed(packages::MANIFEST))
                } else {
                    packages::trap(&manifest, &pieces)
                };
                (format!("{name}@{version}"), found?)
            }
            Arrival::Python(name, version) => {
                is_known(Registry::Pypi, &name, &version).then_some(())?;
                let (_, file) = whole.path.as_str().rsplit_once(['/', '\\'])?;
                (format!("{name}=={version}"), listed(file))
            }
            Arrival::Startup(name) => (name, at_startup(&pieces)?),
        };
        // A character has at most four bytes.
        let name: String = name.chars().take(PackageTarget::LONGEST / 4).collect();
        let event = &whole.about;
        Some(Event {
            id: EventId::generate(),
            time: event.time,
            host: event.host.clone(),
            source: Source::new(SOURCE).ok()?,
            action: Action::new("install").ok()?,
            body: Body::Act {
                actor: whole.actor.clone(),
                target: Target::Package(PackageTarget {
                    name: RawText::new(name).ok()?,
                    path: whole.folder()?,
                    trap: found.trap,
                    file: whole.place(&found.file)?,
                }),
            },
            container: None,
            caused_by: None,
            seals: Vec::new(),
        })
    }
}

fn listed(file: &str) -> Found {
    Found {
        trap: Trap::KnownMalicious,
        file: file.to_owned(),
        text: String::new(),
    }
}

/// What a file that Python runs each time that it starts hides.
fn at_startup(pieces: &[Piece]) -> Option<Found> {
    let piece = pieces.first()?;
    let text = String::from_utf8_lossy(&piece.start);
    packages::hidden_at_startup(&text).map(|line| Found {
        trap: Trap::HiddenCode,
        file: piece.name.clone(),
        text: line.to_owned(),
    })
}

#[cfg(test)]
mod tests;
