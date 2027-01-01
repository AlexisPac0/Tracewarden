//! The skills of coding assistants (TW-AI-004, ADR 0067), judged from the files that the sensor sends as they are.
//!
//! The files of a skill come one after the other. Once all are there, what makes it look like a trap is told, once for each version of it. Those that do are remembered:
//! the first time that one of their scripts runs, it is told too. Whoever keeps such a skill after that knows what it is.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tw_os::skills::{self, Piece};
use tw_schema::{
    Action, Body, Event, EventId, FilePath, Process, SkillTarget, Source, Target, Trap,
};

use crate::keep;

/// The source of the events this module builds.
pub const SOURCE: &str = "tw-core.skills";

/// The source of those it reads: `tw_sensor::skills`.
const RAW: &str = "skills";

/// Most bytes of a skill put together, and most files. The sensor sends no more.
const MAX_BYTES: usize = 12 * 1024 * 1024;
const MAX_FILES: usize = 4000;

/// Most skills remembered. Past that, the oldest are forgotten.
const MAX_KNOWN: usize = 1000;

/// `[skills]`: what is remembered of the skills that look like traps.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct SkillsSection {
    /// Where they are remembered (default `/var/lib/tracewarden/skills.json`).
    pub file: PathBuf,
}

impl Default for SkillsSection {
    fn default() -> Self {
        Self {
            file: PathBuf::from(tw_os::places::SKILLS),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
enum Format {
    #[default]
    #[serde(rename = "tw.skills/1")]
    V1,
}

/// A skill that was told.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Known {
    folder: FilePath,
    trap: Trap,
    file: FilePath,
    /// What stands for that file.
    mark: String,
    /// Whether it was told that it runs.
    has_run: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Memory {
    format: Format,
    /// The oldest first.
    skills: Vec<Known>,
}

/// A skill whose files come.
#[derive(Debug)]
struct Coming {
    /// Who brought it, or runs it, and why it is looked at.
    about: Event,
    actor: Process,
    folder: String,
    list: Vec<u8>,
    pieces: Vec<Piece>,
    bytes: usize,
}

#[derive(Debug, Default)]
struct State {
    coming: Option<Coming>,
    memory: Memory,
    /// Where it is kept; `None` for tests that keep nothing.
    file: Option<PathBuf>,
}

/// Turns the files of skills into events. Clones share their state.
#[derive(Debug, Clone, Default)]
pub struct Parser(Arc<Mutex<State>>);

impl Parser {
    /// One that remembers in `file` from one run to the next.
    #[must_use]
    pub fn open(section: &SkillsSection) -> Self {
        let memory = keep::load(&section.file).unwrap_or_else(|error| {
            tracing::error!(
                path = %section.file.display(), %error,
                "cannot read which skills of assistants look like traps: each is told again"
            );
            None
        });
        Self(Arc::new(Mutex::new(State {
            memory: memory.unwrap_or_default(),
            file: Some(section.file.clone()),
            ..State::default()
        })))
    }

    /// What `event` tells, if it is a part of a skill: `None` if it is not.
    #[must_use]
    pub fn parse(&self, event: &Event) -> Option<Vec<Event>> {
        if event.source.as_str() != RAW {
            return None;
        }
        // It is whole at any time, even if a thread panicked while it held it.
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let whole = state.put_together(event);
        Some(
            whole
                .and_then(|coming| state.judge(coming))
                .into_iter()
                .collect(),
        )
    }

    /// Whether `event` is a program that starts from a skill that looks like a trap: what to tell of it.
    #[must_use]
    pub fn hear(&self, event: &Event) -> Option<Event> {
        let Body::Act {
            actor,
            target: Target::Process(target),
        } = &event.body
        else {
            return None;
        };
        let start = &target.start;
        if start.own_network || start.work.is_some() {
            return None;
        }
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.memory.skills.is_empty() {
            return None;
        }
        let paths = [start.script.as_ref(), Some(&target.exe)];
        let known = paths.into_iter().flatten().find_map(|path| {
            let mut all = state.memory.skills.iter();
            all.find(|known| is_in(known.folder.as_str(), path.as_str()))
        });
        let known = known.filter(|known| !known.has_run)?.clone();
        let runs = Process {
            pid: start.pid.unwrap_or(actor.pid),
            ppid: start.pid.map_or(actor.ppid, |_| Some(actor.pid)),
            uid: start.uid.unwrap_or(actor.uid),
            exe: target.exe.clone(),
        };
        state.runs(&known.folder);
        told(event, "run", runs, known, Some(event.id))
    }
}

impl State {
    /// Adds a part; gives the skill once it is whole.
    fn put_together(&mut self, event: &Event) -> Option<Coming> {
        let record = match &event.body {
            Body::Act {
                actor,
                target: Target::File(file),
            } => {
                let (folder, _) = file.path.as_str().rsplit_once(['/', '\\'])?;
                self.coming = Some(Coming {
                    about: event.clone(),
                    actor: actor.clone(),
                    folder: folder.to_owned(),
                    list: Vec::new(),
                    pieces: Vec::new(),
                    bytes: 0,
                });
                return None;
            }
            Body::Log(log) => log.record().as_bytes(),
            _ => return None,
        };
        let action = event.action.as_str();
        if action == "end" {
            return self.coming.take();
        }
        let coming = self.coming.as_mut()?;
        coming.bytes += record.len();
        let has_room = coming.bytes <= MAX_BYTES && coming.pieces.len() < MAX_FILES;
        let into = match action {
            "list" => Some(&mut coming.list),
            "file" => {
                coming.pieces.push(Piece {
                    name: String::from_utf8_lossy(record).into_owned(),
                    start: Vec::new(),
                });
                return None;
            }
            _ => coming.pieces.last_mut().map(|piece| &mut piece.start),
        };
        match into.filter(|_| has_room) {
            Some(into) => into.extend_from_slice(record),
            // A part was lost, or someone else sends them: the rest says nothing.
            None => self.coming = None,
        }
        None
    }

    /// What to tell of a skill, if it looks like a trap and was not told.
    fn judge(&mut self, coming: Coming) -> Option<Event> {
        let Coming {
            about,
            actor,
            folder,
            list,
            mut pieces,
            ..
        } = coming;
        pieces.extend(skills::from_list(&String::from_utf8_lossy(&list)));
        let folder = FilePath::new(folder).ok()?;
        let mut all = self.memory.skills.iter();
        let before = all.find(|known| known.folder == folder).cloned();
        let Some(worst) = skills::traps(&pieces).into_iter().next() else {
            if before.is_some() {
                self.memory.skills.retain(|known| known.folder != folder);
                self.save();
            }
            return None;
        };
        let separator = if folder.as_str().contains('\\') {
            "\\"
        } else {
            "/"
        };
        let file = format!(
            "{}{separator}{}",
            folder.as_str(),
            worst.file.replace('/', separator)
        );
        let start = pieces.iter().find(|piece| piece.name == worst.file);
        let known = Known {
            folder: folder.clone(),
            trap: worst.trap,
            file: FilePath::new(file).ok()?,
            mark: mark(start.map_or(&[], |piece| &piece.start)),
            has_run: false,
        };
        let before = before.filter(|before| {
            (before.trap, &before.file, &before.mark) == (known.trap, &known.file, &known.mark)
        });
        let is_known = before.is_some();
        if !is_known {
            self.memory.skills.retain(|known| known.folder != folder);
            if self.memory.skills.len() >= MAX_KNOWN {
                self.memory.skills.remove(0);
            }
            self.memory.skills.push(known.clone());
            self.save();
        }
        let action = about.action.as_str().to_owned();
        if action == "run" {
            if before.is_some_and(|before| before.has_run) {
                return None;
            }
            self.runs(&folder);
        } else if is_known {
            return None;
        }
        told(&about, &action, actor, known, None)
    }

    /// The skill in `folder` runs, and it is told.
    fn runs(&mut self, folder: &FilePath) {
        let mut all = self.memory.skills.iter_mut();
        if let Some(known) = all.find(|known| known.folder == *folder) {
            known.has_run = true;
        }
        self.save();
    }

    fn save(&self) {
        let Some(file) = &self.file else {
            return;
        };
        if let Err(error) = keep::save(file, &self.memory) {
            tracing::error!(path = %file.display(), %error, "cannot write which skills of assistants look like traps");
        }
    }
}

/// The event about a skill, which `event` told of.
fn told(
    event: &Event,
    action: &str,
    actor: Process,
    known: Known,
    caused_by: Option<EventId>,
) -> Option<Event> {
    let Known {
        folder, trap, file, ..
    } = known;
    Some(Event {
        id: EventId::generate(),
        time: event.time,
        host: event.host.clone(),
        source: Source::new(SOURCE).ok()?,
        action: Action::new(action).ok()?,
        body: Body::Act {
            actor,
            target: Target::Skill(SkillTarget {
                path: folder,
                trap,
                file,
            }),
        },
        container: None,
        caused_by,
        seals: Vec::new(),
    })
}

/// What stands for the content of a file.
fn mark(start: &[u8]) -> String {
    let mut text = String::new();
    for byte in Sha256::digest(start).iter().take(16) {
        // Writing to a `String` cannot fail.
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// Whether `path` is in `folder`. A path that was typed from elsewhere, as Windows gives it, is known by its end: `.claude\skills\audit\run.mjs`.
fn is_in(folder: &str, path: &str) -> bool {
    let is_windows = folder.contains('\\');
    let plain = |path: &str| {
        let path = path.replace('\\', "/");
        if is_windows {
            path.to_lowercase()
        } else {
            path
        }
    };
    let (folder, path) = (plain(folder), plain(path));
    let is_whole = path.starts_with('/') || path.as_bytes().get(1) == Some(&b':');
    if is_whole {
        let rest = path.strip_prefix(&*folder);
        return rest.is_some_and(|rest| rest.starts_with('/'));
    }
    let path = path.trim_start_matches("./");
    let ends = path.match_indices('/').map(|(at, _)| &path[..at]);
    // With one name alone, it could be any folder of that name.
    let mut ends = ends.filter(|end| end.contains("skills/"));
    ends.any(|end| {
        folder
            .strip_suffix(end)
            .is_some_and(|rest| rest.ends_with('/'))
    })
}

#[cfg(test)]
mod tests;
