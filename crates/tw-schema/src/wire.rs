//! JSON form of `tw.event/1`.
//!
//! The public types are shaped for Rust: the category follows from the target, truncation is a
//! single `Option`. The JSON form is flatter. This module converts between the two, and is the
//! only place that knows the JSON layout:
//!
//! - encoding borrows the event ([`WireEventRef`]), so nothing is copied;
//! - decoding reads [`WireEvent`], where every field is already validated by its own type, then
//!   checks the rules that involve several fields (category against target, truncation).
//!
//! When `tw.event/2` arrives, decoding will dispatch on the version and keep this module for
//! version 1, so journals written by older builds stay readable.

use std::fmt;

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::event::{Container, FileTarget, Process, ProcessTarget, Target};
use crate::{
    Action, Arg, Argv, ArgvTruncation, Category, Event, EventId, FilePath, Hostname,
    SCHEMA_VERSION, Source, Timestamp, ValidationError,
};

/// The `schema` field: always written as [`SCHEMA_VERSION`], refused on any other value.
pub(crate) struct SchemaVersion;

impl Serialize for SchemaVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(SCHEMA_VERSION)
    }
}

impl<'de> Deserialize<'de> for SchemaVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SchemaVisitor;

        impl Visitor<'_> for SchemaVisitor {
            type Value = SchemaVersion;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "the schema identifier \"{SCHEMA_VERSION}\"")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<SchemaVersion, E> {
                if value == SCHEMA_VERSION {
                    Ok(SchemaVersion)
                } else {
                    Err(E::custom(format_args!(
                        "unsupported event schema {}, this build reads \"{SCHEMA_VERSION}\"",
                        preview(value)
                    )))
                }
            }
        }

        deserializer.deserialize_str(SchemaVisitor)
    }
}

/// Quotes at most 32 characters of untrusted text for an error message, with control
/// characters escaped, so an error can neither flood nor inject into a log or a terminal.
fn preview(value: &str) -> String {
    const MAX_CHARS: usize = 32;
    let head: String = value.chars().take(MAX_CHARS).collect();
    let ellipsis = if head.len() < value.len() { "…" } else { "" };
    format!("{head:?}{ellipsis}")
}

/// An event as read from JSON, before the checks that involve several fields.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireEvent {
    #[expect(dead_code, reason = "checked while decoding, nothing to keep")]
    schema: SchemaVersion,
    id: EventId,
    time: Timestamp,
    host: Hostname,
    source: Source,
    category: Category,
    action: Action,
    actor: Process,
    target: WireTarget,
    #[serde(default)]
    container: Option<Container>,
    #[serde(default)]
    caused_by: Option<EventId>,
}

/// The target as read from JSON: every field a target of any category may have.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireTarget {
    exe: Option<FilePath>,
    argv: Option<WireArgv>,
    argv_truncated: Option<bool>,
    argv_original_count: Option<u64>,
    argv_original_bytes: Option<u64>,
    path: Option<FilePath>,
}

/// Arguments as read from JSON, refused as soon as there are too many.
struct WireArgv(Vec<Arg>);

impl<'de> Deserialize<'de> for WireArgv {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ArgvVisitor;

        impl<'de> Visitor<'de> for ArgvVisitor {
            type Value = WireArgv;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a list of at most {} arguments", Argv::MAX_ARGS)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<WireArgv, A::Error> {
                // The size hint comes from the input: never trust it beyond the limit.
                let hint = seq.size_hint().unwrap_or(0).min(Argv::MAX_ARGS);
                let mut args = Vec::with_capacity(hint);
                while let Some(arg) = seq.next_element::<Arg>()? {
                    if args.len() == Argv::MAX_ARGS {
                        return Err(de::Error::custom(format_args!(
                            "`argv` has more than {} items",
                            Argv::MAX_ARGS
                        )));
                    }
                    args.push(arg);
                }
                Ok(WireArgv(args))
            }
        }

        deserializer.deserialize_seq(ArgvVisitor)
    }
}

impl TryFrom<WireEvent> for Event {
    type Error = ValidationError;

    fn try_from(wire: WireEvent) -> Result<Self, Self::Error> {
        let WireEvent {
            schema: _,
            id,
            time,
            host,
            source,
            category,
            action,
            actor,
            target,
            container,
            caused_by,
        } = wire;
        Ok(Self {
            id,
            time,
            host,
            source,
            action,
            actor,
            target: target.into_target(category)?,
            container,
            caused_by,
        })
    }
}

impl WireTarget {
    /// Builds the target the category calls for, refusing missing and foreign fields.
    fn into_target(self, category: Category) -> Result<Target, ValidationError> {
        let missing = |field| ValidationError::MissingField { category, field };
        let refuse_present =
            |fields: &[(&'static str, bool)]| match fields.iter().find(|(_, present)| *present) {
                Some(&(field, _)) => Err(ValidationError::UnexpectedField { category, field }),
                None => Ok(()),
            };

        match category {
            Category::Process => {
                refuse_present(&[("target.path", self.path.is_some())])?;
                let exe = self.exe.ok_or_else(|| missing("target.exe"))?;
                let WireArgv(args) = self.argv.ok_or_else(|| missing("target.argv"))?;
                let argv = match (
                    self.argv_truncated,
                    self.argv_original_count,
                    self.argv_original_bytes,
                ) {
                    (None | Some(false), None, None) => Argv::new(args)?,
                    (Some(true), Some(count), Some(bytes)) => {
                        Argv::with_truncation(args, ArgvTruncation::new(count, bytes))?
                    }
                    _ => {
                        return Err(ValidationError::InconsistentTruncation {
                            reason: "`argv_truncated: true` requires `argv_original_count` and \
                                     `argv_original_bytes`, which are only allowed with it",
                        });
                    }
                };
                Ok(Target::Process(ProcessTarget { exe, argv }))
            }
            Category::File => {
                refuse_present(&[
                    ("target.exe", self.exe.is_some()),
                    ("target.argv", self.argv.is_some()),
                    ("target.argv_truncated", self.argv_truncated.is_some()),
                    (
                        "target.argv_original_count",
                        self.argv_original_count.is_some(),
                    ),
                    (
                        "target.argv_original_bytes",
                        self.argv_original_bytes.is_some(),
                    ),
                ])?;
                let path = self.path.ok_or_else(|| missing("target.path"))?;
                Ok(Target::File(FileTarget { path }))
            }
        }
    }
}

/// An event borrowed for encoding. Field order is the JSON order: `schema` comes first.
#[derive(Serialize)]
pub(crate) struct WireEventRef<'a> {
    schema: SchemaVersion,
    id: &'a EventId,
    time: &'a Timestamp,
    host: &'a Hostname,
    source: &'a Source,
    category: Category,
    action: &'a Action,
    actor: &'a Process,
    target: WireTargetRef<'a>,
    container: Option<&'a Container>,
    caused_by: Option<&'a EventId>,
}

impl<'a> WireEventRef<'a> {
    pub(crate) fn new(event: &'a Event) -> Self {
        Self {
            schema: SchemaVersion,
            id: &event.id,
            time: &event.time,
            host: &event.host,
            source: &event.source,
            category: event.category(),
            action: &event.action,
            actor: &event.actor,
            target: WireTargetRef::new(&event.target),
            container: event.container.as_ref(),
            caused_by: event.caused_by.as_ref(),
        }
    }
}

/// A target borrowed for encoding; absent fields are left out of the JSON.
#[derive(Serialize, Default)]
struct WireTargetRef<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    exe: Option<&'a FilePath>,
    #[serde(skip_serializing_if = "Option::is_none")]
    argv: Option<&'a [Arg]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    argv_truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    argv_original_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    argv_original_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<&'a FilePath>,
}

impl<'a> WireTargetRef<'a> {
    fn new(target: &'a Target) -> Self {
        match target {
            Target::Process(process) => {
                let truncation = process.argv.truncation();
                Self {
                    exe: Some(&process.exe),
                    argv: Some(process.argv.args()),
                    argv_truncated: truncation.map(|_| true),
                    argv_original_count: truncation.map(ArgvTruncation::original_count),
                    argv_original_bytes: truncation.map(ArgvTruncation::original_bytes),
                    ..Self::default()
                }
            }
            Target::File(file) => Self {
                path: Some(&file.path),
                ..Self::default()
            },
        }
    }
}
