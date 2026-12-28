//! The extensions of the browsers (TW-EXE-019, TW-EXE-020, TW-EXE-021, ADR 0053), read from the files that the sensor sends as they are.
//!
//! Each file comes in pieces. Once whole, it is compared with what was known of it: an extension that was not there is told, and so is one that now comes from
//! elsewhere. The first time that a file is seen, all that it has is taken as known: it is a browser that was there before Tracewarden, or a new one. Only what runs from a
//! folder is told, unless Tracewarden itself is new: a thief makes a new profile as well.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tw_os::extensions;
use tw_schema::{Action, Body, Event, EventId, Extension, FilePath, Origin, Source, Timestamp};

use crate::keep;

/// The source of the events this module builds.
pub const SOURCE: &str = "tw-core.extensions";

/// The source of those it reads: `tw_sensor::extensions`.
const RAW: &str = "browser.extensions";

/// Largest file put together. The sensor sends none that is larger.
const MAX_BYTES: usize = 8 * 1024 * 1024;

/// Most files remembered, and most extensions in each.
const MAX_FILES: usize = 512;
const MAX_EXTENSIONS: usize = 1000;

/// How long all is taken as known, when nothing was: the files that were there before come one after the other.
const FIRST_LOOK: Duration = Duration::from_secs(600);

/// `[extensions]`: what is remembered of the extensions of the browsers.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct ExtensionsSection {
    /// Where they are remembered (default `/var/lib/tracewarden/extensions.json`).
    pub file: PathBuf,
}

impl Default for ExtensionsSection {
    fn default() -> Self {
        Self {
            file: PathBuf::from(tw_os::places::EXTENSIONS),
        }
    }
}

/// Where an extension came from, the last time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Place {
    origin: Origin,
    /// The folder that it runs from, if it is not with the others.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    folder: Option<FilePath>,
}

impl Place {
    fn of(extension: &Extension) -> Self {
        Self {
            origin: extension.origin,
            folder: (extension.origin == Origin::Folder).then(|| extension.path.clone()),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
enum Format {
    #[default]
    #[serde(rename = "tw.extensions/1")]
    V1,
}

/// What is known of each file, by its path, then by the number of each extension. One that is gone stays known: it is no news when it comes back from the same place.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Known {
    format: Format,
    files: BTreeMap<String, BTreeMap<String, Place>>,
}

impl Known {
    /// Remembers what the file at `path` has, and gives what is new, each with whether it was known from elsewhere. In the first look, all is taken as known in a
    /// file that was not.
    fn learn(
        &mut self,
        path: &FilePath,
        found: Vec<Extension>,
        is_first_look: bool,
    ) -> (Vec<(Extension, bool)>, bool) {
        let is_first = !self.files.contains_key(path.as_str());
        if is_first && self.files.len() >= MAX_FILES {
            return (Vec::new(), false);
        }
        let known = self.files.entry(path.as_str().to_owned()).or_default();
        let mut new = Vec::new();
        let mut is_changed = is_first;
        for extension in found {
            let place = Place::of(&extension);
            let before = known.get(extension.id.as_str());
            if before == Some(&place) || (before.is_none() && known.len() >= MAX_EXTENSIONS) {
                continue;
            }
            let was_known = known
                .insert(extension.id.as_str().to_owned(), place)
                .is_some();
            is_changed = true;
            if !is_first || (extension.origin == Origin::Folder && !is_first_look) {
                new.push((extension, was_known));
            }
        }
        (new, is_changed)
    }
}

#[derive(Debug, Default)]
struct State {
    /// The file whose pieces come, and what came of it.
    pieces: Option<(FilePath, Vec<u8>)>,
    known: Known,
    /// When the first file came, if nothing was known when it started.
    first: Option<Timestamp>,
    /// Whether something was.
    is_old: bool,
    /// Where it is kept; `None` for tests that keep nothing.
    file: Option<PathBuf>,
}

/// Turns the files of the browsers into events. Clones share their state.
#[derive(Debug, Clone, Default)]
pub struct Parser(Arc<Mutex<State>>);

impl Parser {
    /// One that remembers in `file` from one run to the next.
    #[must_use]
    pub fn open(section: &ExtensionsSection) -> Self {
        let known = keep::load(&section.file).unwrap_or_else(|error| {
            tracing::error!(
                path = %section.file.display(), %error,
                "cannot read the extensions seen before: those that the browsers have now are taken as known"
            );
            None
        });
        Self(Arc::new(Mutex::new(State {
            pieces: None,
            first: None,
            is_old: known.is_some(),
            known: known.unwrap_or_default(),
            file: Some(section.file.clone()),
        })))
    }

    /// What `event` tells, if it is a piece of one of these files: `None` if it is not.
    #[must_use]
    pub fn parse(&self, event: &Event) -> Option<Vec<Event>> {
        let Body::Log(record) = &event.body else {
            return None;
        };
        let path = record.log().filter(|_| event.source.as_str() == RAW)?;
        // It is whole at any time, even if a thread panicked while it held it.
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let text = state.put_together(event.action.as_str(), path, record.record().as_bytes());
        let Some(text) = text else {
            return Some(Vec::new());
        };
        let found = match extensions::in_file(path, &text) {
            Ok(found) => found,
            Err(error) => {
                tracing::warn!(path = path.as_str().escape_debug().to_string(), %error, "cannot read which extensions a browser has");
                return Some(Vec::new());
            }
        };
        let is_first_look = state.is_first_look(event.time);
        let (new, is_changed) = state.known.learn(path, found, is_first_look);
        if is_changed {
            state.save();
        }
        Some(
            new.into_iter()
                .filter_map(|(extension, was_known)| told(event, extension, was_known))
                .collect(),
        )
    }
}

impl State {
    /// Adds a piece; gives the file once it is whole.
    fn put_together(&mut self, action: &str, path: &FilePath, piece: &[u8]) -> Option<Vec<u8>> {
        match action {
            "whole" => {
                self.pieces = None;
                return Some(piece.to_vec());
            }
            "start" => {
                self.pieces = Some((path.clone(), piece.to_vec()));
                return None;
            }
            _ => {}
        }
        // A piece was lost: the rest of this file says nothing. It comes again when it changes.
        let (_, text) = self
            .pieces
            .as_mut()
            .filter(|(of, text)| of == path && text.len() + piece.len() <= MAX_BYTES)?;
        text.extend_from_slice(piece);
        if action == "end" {
            return self.pieces.take().map(|(_, text)| text);
        }
        None
    }

    /// Whether what comes at `now` may have been there before Tracewarden.
    fn is_first_look(&mut self, now: Timestamp) -> bool {
        if self.is_old {
            return false;
        }
        let first = *self.first.get_or_insert(now);
        let since = now.as_unix_nanos().saturating_sub(first.as_unix_nanos());
        since < i128::from(FIRST_LOOK.as_secs()) * 1_000_000_000
    }

    fn save(&self) {
        let Some(file) = &self.file else {
            return;
        };
        if let Err(error) = keep::save(file, &self.known) {
            tracing::error!(path = %file.display(), %error, "cannot write the extensions of the browsers");
        }
    }
}

/// The event about `extension`, which `event` told of.
fn told(event: &Event, extension: Extension, was_known: bool) -> Option<Event> {
    // Constants, which always fit.
    let action = Action::new(if was_known { "move" } else { "add" }).ok()?;
    Some(Event {
        id: EventId::generate(),
        time: event.time,
        host: event.host.clone(),
        source: Source::new(SOURCE).ok()?,
        action,
        body: Body::Extension(extension),
        container: None,
        caused_by: None,
        seals: Vec::new(),
    })
}

#[cfg(test)]
mod tests;
