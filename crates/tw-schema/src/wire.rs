//! JSON form of `tw.event/2`, and decoding of `tw.event/1`.
//!
//! The public types are shaped for Rust: the category follows from the body, truncation is a
//! single `Option`. The JSON form is flatter. This module converts between the two, and is the
//! only place that knows the JSON layout:
//!
//! - encoding borrows the event ([`WireEventRef`]), so nothing is copied, and always writes
//!   [`SCHEMA_VERSION`];
//! - decoding reads [`WireEvent`], where every field is already validated by its own type, then
//!   checks the rules that involve several fields (category against target and actor,
//!   truncation) and the rules of the version the event declares.
//!
//! Version 2 is version 1 plus the `log` category and an `actor.ppid` that may be `null`, so
//! one reader covers both: a version 1 event is refused anything version 2 added. Journals
//! written by older builds stay readable.

use std::fmt;

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::event::{Container, FileTarget, Process, ProcessTarget, Target};
use crate::{
    Action, Arg, Argv, ArgvTruncation, Body, Category, Event, EventId, FilePath, Hostname,
    LogRecord, RawText, SCHEMA_VERSION, Source, Timestamp, ValidationError,
};

/// A schema version this build reads.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Version {
    V1,
    V2,
}

impl Version {
    fn as_str(self) -> &'static str {
        match self {
            Self::V1 => "tw.event/1",
            Self::V2 => "tw.event/2",
        }
    }
}

/// The `schema` field as written: always [`SCHEMA_VERSION`].
struct CurrentSchema;

impl Serialize for CurrentSchema {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(SCHEMA_VERSION)
    }
}

/// The `schema` field as read: a known version, any other value refused.
struct DeclaredSchema(Version);

impl<'de> Deserialize<'de> for DeclaredSchema {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SchemaVisitor;

        impl Visitor<'_> for SchemaVisitor {
            type Value = DeclaredSchema;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(r#"the schema identifier "tw.event/1" or "tw.event/2""#)
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<DeclaredSchema, E> {
                [Version::V1, Version::V2]
                    .into_iter()
                    .find(|version| version.as_str() == value)
                    .map(DeclaredSchema)
                    .ok_or_else(|| {
                        E::custom(format_args!(
                            r#"unsupported event schema {}, this build reads "tw.event/1" and "tw.event/2""#,
                            preview(value)
                        ))
                    })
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
    schema: DeclaredSchema,
    id: EventId,
    time: Timestamp,
    host: Hostname,
    source: Source,
    category: Category,
    action: Action,
    #[serde(default)]
    actor: Option<WireProcess>,
    target: WireTarget,
    #[serde(default)]
    container: Option<Container>,
    #[serde(default)]
    caused_by: Option<EventId>,
}

/// The actor as read from JSON. `ppid` is `None` when the key is missing and `Some(None)` when
/// it is `null`; whether `null` is allowed depends on the version.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireProcess {
    pid: u32,
    #[serde(default, deserialize_with = "present")]
    ppid: Option<Option<u32>>,
    uid: u32,
    exe: FilePath,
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
    record: Option<RawText>,
    record_original_bytes: Option<u64>,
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
            schema: DeclaredSchema(version),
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
        if version == Version::V1 && !matches!(category, Category::Process | Category::File) {
            return Err(ValidationError::CategoryNotInVersion {
                category,
                schema: version.as_str(),
            });
        }
        let body = match (category, actor) {
            (Category::Log, None) => Body::Log(target.into_log()?),
            (_, None) => {
                return Err(ValidationError::MissingField {
                    category,
                    field: "actor",
                });
            }
            (_, Some(actor)) => Body::Act {
                actor: actor.into_process(version, category)?,
                target: target.into_target(category)?,
            },
        };
        Ok(Self {
            id,
            time,
            host,
            source,
            action,
            body,
            container,
            caused_by,
        })
    }
}

impl WireProcess {
    fn into_process(
        self,
        version: Version,
        category: Category,
    ) -> Result<Process, ValidationError> {
        // The key is required in both versions, since writers always write it; version 1 also
        // requires a number.
        let ppid = match self.ppid {
            Some(Some(ppid)) => Some(ppid),
            Some(None) if version == Version::V2 => None,
            _ => {
                return Err(ValidationError::MissingField {
                    category,
                    field: "actor.ppid",
                });
            }
        };
        Ok(Process {
            pid: self.pid,
            ppid,
            uid: self.uid,
            exe: self.exe,
        })
    }
}

impl WireTarget {
    /// Every field, as written in JSON, and whether it is present.
    fn fields(&self) -> [(&'static str, bool); 8] {
        [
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
            ("target.path", self.path.is_some()),
            ("target.record", self.record.is_some()),
            (
                "target.record_original_bytes",
                self.record_original_bytes.is_some(),
            ),
        ]
    }

    /// Refuses any field present that `category` does not allow.
    fn allow_only(&self, category: Category, allowed: &[&str]) -> Result<(), ValidationError> {
        match self
            .fields()
            .into_iter()
            .find(|(field, present)| *present && !allowed.contains(field))
        {
            Some((field, _)) => Err(ValidationError::UnexpectedField { category, field }),
            None => Ok(()),
        }
    }

    /// Builds the target the category calls for, refusing missing and foreign fields.
    fn into_target(self, category: Category) -> Result<Target, ValidationError> {
        let missing = |field| ValidationError::MissingField { category, field };
        match category {
            Category::Process => {
                self.allow_only(
                    category,
                    &[
                        "target.exe",
                        "target.argv",
                        "target.argv_truncated",
                        "target.argv_original_count",
                        "target.argv_original_bytes",
                    ],
                )?;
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
                            field: "argv",
                            reason: "`argv_truncated: true` requires `argv_original_count` and \
                                     `argv_original_bytes`, which are only allowed with it",
                        });
                    }
                };
                Ok(Target::Process(ProcessTarget { exe, argv }))
            }
            Category::File => {
                self.allow_only(category, &["target.path"])?;
                let path = self.path.ok_or_else(|| missing("target.path"))?;
                Ok(Target::File(FileTarget { path }))
            }
            // A log event without an actor goes to `into_log`: one with an actor ends here.
            Category::Log => Err(ValidationError::UnexpectedField {
                category,
                field: "actor",
            }),
        }
    }

    /// Builds the record of a log event, refusing every other field.
    fn into_log(self) -> Result<LogRecord, ValidationError> {
        let category = Category::Log;
        self.allow_only(category, &["target.record", "target.record_original_bytes"])?;
        let record = self.record.ok_or(ValidationError::MissingField {
            category,
            field: "target.record",
        })?;
        match self.record_original_bytes {
            None => Ok(LogRecord::new(record)),
            Some(original) => LogRecord::with_original_bytes(record, original).ok_or(
                ValidationError::InconsistentTruncation {
                    field: "record",
                    reason: "the record kept is not what a cut of `record_original_bytes` bytes leaves",
                },
            ),
        }
    }
}

/// An event borrowed for encoding. Field order is the JSON order: `schema` comes first.
#[derive(Serialize)]
pub(crate) struct WireEventRef<'a> {
    schema: CurrentSchema,
    id: &'a EventId,
    time: &'a Timestamp,
    host: &'a Hostname,
    source: &'a Source,
    category: Category,
    action: &'a Action,
    #[serde(skip_serializing_if = "Option::is_none")]
    actor: Option<&'a Process>,
    target: WireTargetRef<'a>,
    container: Option<&'a Container>,
    caused_by: Option<&'a EventId>,
}

impl<'a> WireEventRef<'a> {
    pub(crate) fn new(event: &'a Event) -> Self {
        Self {
            schema: CurrentSchema,
            id: &event.id,
            time: &event.time,
            host: &event.host,
            source: &event.source,
            category: event.category(),
            action: &event.action,
            actor: event.actor(),
            target: WireTargetRef::new(&event.body),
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
    #[serde(skip_serializing_if = "Option::is_none")]
    record: Option<&'a RawText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    record_original_bytes: Option<u64>,
}

impl<'a> WireTargetRef<'a> {
    fn new(body: &'a Body) -> Self {
        match body {
            Body::Act {
                target: Target::Process(process),
                ..
            } => {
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
            Body::Act {
                target: Target::File(file),
                ..
            } => Self {
                path: Some(&file.path),
                ..Self::default()
            },
            Body::Log(log) => Self {
                record: Some(log.record()),
                record_original_bytes: log.original_bytes(),
                ..Self::default()
            },
        }
    }
}

/// Reads a field that is present, so that a missing key (the `default`, `None`) can be told
/// apart from a `null` value (`Some(None)`).
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}
