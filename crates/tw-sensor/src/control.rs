//! Tells when a tool runs that lets someone elsewhere see and use this machine (TW-NET-026, TW-NET-027, ADR 0052).
//!
//! What sees programs start says which one is such a tool: [`crate::exec`] on Linux, and the script of `eventlog` on Windows. Here, a tool that was on this machine
//! when we first looked is told from one that came later. That first look is about the names of folders and files, and what runs.
//!
//! - **Each process of a tool that came later is told**, for `tw-act` to stop it. The first one says `run`, and those of the next ten minutes `more`.
//! - **A tool that was there is told once** (`found`), then when it runs, now and then, for the journal.
//! - The names of the tools that were looked for are kept with those that were found: an update of ours that knows one more looks for it first.

#[cfg_attr(unix, path = "control/linux.rs")]
#[cfg_attr(windows, path = "control/windows.rs")]
mod there;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::path::Path;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tw_os::control;
use tw_schema::{
    Action, Body, ControlTarget, Event, EventId, FilePath, Hostname, Process, Source, Target,
    Timestamp, ToolName,
};

use crate::client::{EventSender, Offer, Settled};
use crate::store::Store;

/// The `source` of every event of this module.
const SOURCE: &str = "proc.control";

/// The file in the state directory, its format, and more bytes than it can have.
const FILE: &str = "control.json";
const FORMAT: &str = "tw.control/1";
const MAX_FILE: usize = 64 * 1024;

/// How long the processes that follow the first one of a tool are `more` of it.
const QUIET: Duration = Duration::from_secs(600);

/// How long the first look may take: a disk that does not answer must not let every tool through.
const PATIENCE: Duration = Duration::from_secs(20);

/// Most processes told in a minute. `tw-act` stops fewer.
const MOST: u32 = 64;
const MINUTE: Duration = Duration::from_secs(60);

/// Most processes that wait for the end of the first look.
const MAX_WAITING: usize = 256;

/// A tool, and the process that runs it.
type Runs = (ToolName, Process);

/// What is on this machine: where each tool is, and those that run, where that is known here.
#[derive(Debug, Default)]
struct There {
    places: BTreeMap<ToolName, FilePath>,
    running: Vec<Runs>,
}

/// What is kept from one run to the next.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Known {
    format: String,
    /// The tools that were looked for.
    looked_for: BTreeSet<String>,
    /// Those that were there.
    there: BTreeSet<ToolName>,
}

/// Tells which tools run.
pub(crate) struct Teller {
    host: Hostname,
    source: Source,
    sender: EventSender,
    store: Store,
    known: Known,
    /// What comes at the end of the first look.
    look: Option<Receiver<There>>,
    /// What it found so far.
    found: There,
    /// Whether what ran when we started is still being said.
    listing: bool,
    /// Whether the first look goes on: until both are over, and what they found is told.
    looking: bool,
    since: Instant,
    waiting: Vec<Runs>,
    /// When the first process of each tool was told.
    told: HashMap<ToolName, Instant>,
    /// How many were told in this minute.
    minute: (Instant, u32),
    settled: Settled,
    /// How many events have to be with `tw-core` before anything is kept.
    offered: u64,
    unsaved: bool,
    /// Whether one of them was lost: nothing is kept, and the next run looks again.
    is_lost: bool,
}

impl Teller {
    /// Looks for the tools of this machine, beside. What already runs is said through [`Self::runs`], until `all_was_said`; on Linux, it is part of the look.
    pub(crate) fn new(store: Store, sender: EventSender) -> io::Result<Self> {
        let (tell, look) = channel();
        thread::Builder::new()
            .name("tw-sensor-control".to_owned())
            .spawn(move || {
                // Nobody waits for it any more if it took too long.
                let _ = tell.send(there::look(Path::new(there::ROOT)));
            })?;
        Self::with(store, sender, look)
    }

    fn with(store: Store, sender: EventSender, look: Receiver<There>) -> io::Result<Self> {
        let now = Instant::now();
        Ok(Self {
            host: crate::host::this_host().map_err(io::Error::other)?,
            source: Source::new(SOURCE).map_err(io::Error::other)?,
            known: load(&store),
            sender,
            store,
            look: Some(look),
            found: There::default(),
            listing: cfg!(windows),
            looking: true,
            since: now,
            waiting: Vec::new(),
            told: HashMap::new(),
            minute: (now, 0),
            settled: Settled::default(),
            offered: 0,
            unsaved: false,
            is_lost: false,
        })
    }

    /// The process `actor` runs `tool`.
    pub(crate) fn runs(&mut self, tool: ToolName, actor: Process, now: Instant) {
        if self.looking {
            if self.waiting.len() < MAX_WAITING {
                self.waiting.push((tool, actor));
            }
        } else {
            self.tell(&tool, actor, now);
        }
    }

    /// Every process that ran when we started was said.
    #[cfg(any(windows, test))]
    pub(crate) fn all_was_said(&mut self) {
        self.listing = false;
    }

    /// To be called often: ends the first look, and keeps what it found once `tw-core` has it.
    pub(crate) fn tend(&mut self, now: Instant) {
        if self.looking {
            let is_late = now.duration_since(self.since) >= PATIENCE;
            match self.look.as_ref().map(Receiver::try_recv) {
                Some(Ok(there)) => {
                    self.found = there;
                    self.look = None;
                }
                Some(Err(TryRecvError::Empty)) if !is_late => {}
                Some(Err(_)) => {
                    tracing::error!(
                        "cannot see which tools to control this machine are installed: only those that run are known"
                    );
                    self.look = None;
                }
                None => {}
            }
            self.listing &= !is_late;
            if self.look.is_some() || self.listing {
                return;
            }
            self.looking = false;
            self.first_look_is_over(now);
        }
        self.save();
    }

    fn first_look_is_over(&mut self, now: Instant) {
        let There { places, running } = std::mem::take(&mut self.found);
        let mut running: Vec<Runs> = running;
        // Seen twice if it started during the look.
        for (tool, actor) in std::mem::take(&mut self.waiting) {
            if running.iter().all(|(_, known)| known.pid != actor.pid) {
                running.push((tool, actor));
            }
        }
        let looked_for = &self.known.looked_for;
        let is_wanted = |tool: &ToolName| !looked_for.iter().any(|name| control::is_a(tool, name));
        let mut found: BTreeMap<ToolName, Process> = BTreeMap::new();
        for (tool, actor) in &running {
            if is_wanted(tool) && !found.contains_key(tool) {
                found.insert(tool.clone(), actor.clone());
            }
        }
        for (tool, place) in places {
            if is_wanted(&tool) {
                // Nobody runs it: there is only the place.
                let nobody = Process {
                    pid: 0,
                    ppid: None,
                    uid: 0,
                    exe: place,
                };
                found.entry(tool).or_insert(nobody);
            }
        }
        let names: BTreeSet<String> = control::names().map(str::to_owned).collect();
        if names != self.known.looked_for {
            self.known.looked_for = names;
            self.unsaved = true;
        }
        tracing::info!(
            running = running.len(),
            there_before = found.len(),
            "looked for the tools that control this machine"
        );
        for (tool, actor) in found {
            let target = ControlTarget {
                tool: tool.clone(),
                is_new: false,
                is_found: true,
            };
            self.is_lost |= !self.offer("found", actor, target);
            self.known.there.insert(tool);
        }
        for (tool, actor) in running {
            self.tell(&tool, actor, now);
        }
    }

    fn tell(&mut self, tool: &ToolName, actor: Process, now: Instant) {
        let is_new = !self.known.there.contains(tool);
        self.told
            .retain(|_, at| now.saturating_duration_since(*at) < QUIET);
        let is_first = !self.told.contains_key(tool);
        if !is_first && !is_new {
            return;
        }
        if now.saturating_duration_since(self.minute.0) >= MINUTE {
            self.minute = (now, 0);
        }
        if self.minute.1 >= MOST {
            return;
        }
        self.minute.1 += 1;
        if is_first {
            self.told.insert(tool.clone(), now);
        }
        let target = ControlTarget {
            tool: tool.clone(),
            is_new,
            is_found: false,
        };
        let action = if is_first { "run" } else { "more" };
        if let Some(event) = self.event(action, actor, target) {
            self.sender.send(&event);
        }
    }

    /// Puts an event in the queue that has to be with `tw-core` before anything is kept; whether it took it.
    fn offer(&mut self, action: &str, actor: Process, target: ControlTarget) -> bool {
        let Some(event) = self.event(action, actor, target) else {
            return false;
        };
        let is_queued = matches!(self.sender.offer(&event, &self.settled), Offer::Queued);
        self.offered += u64::from(is_queued);
        is_queued
    }

    fn event(&self, action: &str, actor: Process, target: ControlTarget) -> Option<Event> {
        Some(Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: self.source.clone(),
            action: Action::new(action).ok()?,
            body: Body::Act {
                actor,
                target: Target::Control(target),
            },
            container: None,
            caused_by: None,
            seals: Vec::new(),
        })
    }

    /// Keeps what was found, once `tw-core` has it.
    pub(crate) fn save(&mut self) {
        if !self.unsaved || self.is_lost || self.settled.count() < self.offered {
            return;
        }
        self.unsaved = false;
        self.known.format = FORMAT.to_owned();
        let saved = serde_json::to_vec(&self.known)
            .map_err(io::Error::other)
            .and_then(|bytes| self.store.replace(FILE, &bytes));
        if let Err(error) = saved {
            tracing::error!(%error, "cannot write which tools to control this machine were there");
        }
    }
}

/// What the last run knew. A damaged file is reported, and the run is then like the first one.
fn load(store: &Store) -> Known {
    let parse = |bytes: Vec<u8>| {
        let known: Known = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if known.format == FORMAT {
            Ok(known)
        } else {
            Err(io::Error::other(format!("its format is not {FORMAT}")))
        }
    };
    let read = store.read(FILE, MAX_FILE);
    read.and_then(|bytes| bytes.map(parse).transpose())
        .unwrap_or_else(|error| {
            tracing::error!(
                path = %store.path(FILE).display(), %error,
                "cannot read which tools to control this machine were there: this run is like the first one"
            );
            None
        })
        .unwrap_or_default()
}

/// Adds the tools whose name is that of something in the folder `path`: only names are read, and no link is followed.
fn look_in(path: &Path, places: &mut BTreeMap<ToolName, FilePath>) {
    let is_folder = std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir());
    let Some(names) = is_folder.then(|| std::fs::read_dir(path).ok()).flatten() else {
        return;
    };
    for entry in names.flatten() {
        let name = entry.file_name();
        let Some(tool) = name.to_str().and_then(control::tool_called) else {
            continue;
        };
        if let Ok(place) = FilePath::new(entry.path().to_string_lossy()) {
            places.entry(tool).or_insert(place);
        }
    }
}

#[cfg(test)]
mod tests;
