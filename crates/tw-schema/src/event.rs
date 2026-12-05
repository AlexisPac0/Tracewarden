//! The `tw.event/1` event and its parts.

use std::fmt;

use crate::wire::{WireEvent, WireEventRef};
use crate::{Action, Argv, ContainerId, EventId, FilePath, Hostname, JsonError, Source, Timestamp};

/// One normalised event, as produced by every sensor.
///
/// Every field is already validated, so any `Event` value is valid. Encode and decode it
/// with [`Event::to_json`] and [`Event::from_json`]; the JSON form is described in
/// `docs/ARCHITECTURE.md`. The category is not stored: it follows from the [`Target`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(try_from = "WireEvent")]
pub struct Event {
    /// Unique identifier of this event.
    pub id: EventId,
    /// When the event happened.
    pub time: Timestamp,
    /// Host that observed the event.
    pub host: Hostname,
    /// Component that produced the event, such as `ebpf.exec`.
    pub source: Source,
    /// What happened, such as `exec`.
    pub action: Action,
    /// Process that performed the action.
    pub actor: Process,
    /// What the action was performed on.
    pub target: Target,
    /// Container the actor runs in, if any.
    pub container: Option<Container>,
    /// Event that caused this one, if known; the provenance graph is built from it.
    pub caused_by: Option<EventId>,
}

impl Event {
    /// Category of the event, which follows from its target.
    #[must_use]
    pub fn category(&self) -> Category {
        self.target.category()
    }

    /// Encodes the event as one line of JSON, with `schema` first.
    ///
    /// # Errors
    ///
    /// Returns a [`JsonError`] if the encoder fails, which the types of this crate do not
    /// cause in practice.
    pub fn to_json(&self) -> Result<String, JsonError> {
        serde_json::to_string(self).map_err(JsonError)
    }

    /// Decodes and validates an event.
    ///
    /// Input must be UTF-8 JSON for schema `tw.event/1`. Unknown fields, duplicate keys, a
    /// category that does not match the target and any value outside the schema limits are
    /// refused. Callers must cap the input size before calling this: the decoder reads a whole
    /// string before its length is checked.
    ///
    /// # Errors
    ///
    /// Returns a [`JsonError`] describing the first problem found.
    pub fn from_json(input: &[u8]) -> Result<Self, JsonError> {
        serde_json::from_slice(input).map_err(JsonError)
    }
}

impl serde::Serialize for Event {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        WireEventRef::new(self).serialize(serializer)
    }
}

/// Family of an event; it decides the shape of the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Category {
    /// A process was started, stopped or changed; the target is a [`ProcessTarget`].
    Process,
    /// A file was read, written or changed; the target is a [`FileTarget`].
    File,
}

impl Category {
    /// Name of the category, as written in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Process => "process",
            Self::File => "file",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A process, as seen when it acted.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Process {
    /// Process ID.
    pub pid: u32,
    /// Parent process ID.
    pub ppid: u32,
    /// Real user ID.
    pub uid: u32,
    /// Path of the executable.
    pub exe: FilePath,
}

/// What an action was performed on. The variant decides the event's [`Category`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Target {
    /// A process that was executed: category `process`.
    Process(ProcessTarget),
    /// A file: category `file`.
    File(FileTarget),
}

impl Target {
    /// Category of an event with this target.
    #[must_use]
    pub fn category(&self) -> Category {
        match self {
            Self::Process(_) => Category::Process,
            Self::File(_) => Category::File,
        }
    }
}

/// Target of a `process` event: the program and its arguments.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProcessTarget {
    /// Path of the executable.
    pub exe: FilePath,
    /// Arguments, possibly truncated (see [`Argv::truncating`]).
    pub argv: Argv,
}

/// Target of a `file` event.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileTarget {
    /// Path of the file.
    pub path: FilePath,
}

/// The container an actor runs in.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Container {
    /// Container identifier.
    pub id: ContainerId,
}
