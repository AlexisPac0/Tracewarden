//! JSON form of `tw.event/6`, and decoding of the versions before it.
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
//! Version 2 is version 1 plus the `authentication`, `log`, `file_change`, `web_request`,
//! `device`, `port`, `connection` and `system` categories and an `actor.ppid` that may be `null`, so one reader covers both: a version 1 event is refused anything
//! version 2 added. Version 3 is version 2 plus three values of `target.secret`: `keyboard`, `screen` and `clipboard` (ADR 0048),
//! `target.script` in a `file` event, `seals` (ADR 0049), and the `control` (ADR 0052) and `extension` (ADR 0053)
//! categories. Version 4 is version 3 plus four more values of `target.secret`: `ai_token`, `wallet` and `session` (ADR 0055), and
//! `decoy` (ADR 0056); `target.work` (ADR 0058) and `target.input` (ADR 0059) in a `process` event; `target.pid` in that one and in a `system` event (ADR 0061); and more of what this one is about.
//! Version 5 is version 4 plus `target.downloaded_from` and `target.signed_by` in a `process` event (ADR 0064).
//! Journals written by older builds stay readable.

use std::fmt;
use std::net::IpAddr;

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::approval::Seal;
use crate::event::{
    Container, FileTarget, MAX_ADDRESS, Process, ProcessTarget, Secret, Start, Target, Work,
};
use crate::{
    Action, Arg, Argv, ArgvTruncation, AuthenticationTarget, Body, BrowserName, Category, Change,
    CommandLine, ConnectionTarget, ControlTarget, CutText, Device, DeviceId, DeviceKinds, Event,
    EventId, Extension, ExtensionId, FileChange, FilePath, FileState, Hostname, Keyword, LogRecord,
    Origin, Outcome, PackageTarget, PortTarget, Privilege, Protocol, RawText, Remote,
    SCHEMA_VERSION, Sign, SkillTarget, Source, SystemChange, SystemName, Timestamp, ToolName,
    Trace, Trap, UserName, ValidationError, Verb, WebRequest,
};

/// A schema version this build reads.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Version {
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
}

impl Version {
    fn as_str(self) -> &'static str {
        match self {
            Self::V1 => "tw.event/1",
            Self::V2 => "tw.event/2",
            Self::V3 => "tw.event/3",
            Self::V4 => "tw.event/4",
            Self::V5 => "tw.event/5",
            Self::V6 => "tw.event/6",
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
                f.write_str("a schema identifier from \"tw.event/1\" to \"tw.event/6\"")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<DeclaredSchema, E> {
                [Version::V1, Version::V2, Version::V3, Version::V4, Version::V5, Version::V6]
                    .into_iter()
                    .find(|version| version.as_str() == value)
                    .map(DeclaredSchema)
                    .ok_or_else(|| {
                        E::custom(format_args!(
                            r#"unsupported event schema {}, this build reads "tw.event/1" to "tw.event/6""#,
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
pub(crate) fn preview(value: &str) -> String {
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
    #[serde(default)]
    seals: Vec<Seal>,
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
    service: Option<Keyword>,
    outcome: Option<Outcome>,
    user: Option<RawText>,
    user_original_bytes: Option<u64>,
    method: Option<Keyword>,
    source_ip: Option<IpAddr>,
    source_port: Option<u16>,
    record: Option<RawText>,
    record_original_bytes: Option<u64>,
    before: Option<FileState>,
    after: Option<FileState>,
    log: Option<FilePath>,
    verb: Option<Verb>,
    uri: Option<RawText>,
    uri_original_bytes: Option<u64>,
    status: Option<u16>,
    user_agent: Option<RawText>,
    user_agent_original_bytes: Option<u64>,
    sign: Option<Sign>,
    size: Option<u64>,
    fallback: Option<bool>,
    vendor_id: Option<DeviceId>,
    product_id: Option<DeviceId>,
    vendor: Option<RawText>,
    product: Option<RawText>,
    serial: Option<RawText>,
    is: Option<DeviceKinds>,
    new: Option<bool>,
    port: Option<Keyword>,
    secret: Option<Secret>,
    scrambled: Option<bool>,
    privilege: Option<Privilege>,
    protocol: Option<Protocol>,
    address: Option<IpAddr>,
    port_number: Option<u16>,
    program: Option<FilePath>,
    uid: Option<u32>,
    pid: Option<u32>,
    script: Option<FilePath>,
    fileless: Option<bool>,
    gained_root: Option<bool>,
    own_network: Option<bool>,
    remote_ip: Option<IpAddr>,
    remote_port: Option<u16>,
    work: Option<Work>,
    input: Option<RawText>,
    input_original_bytes: Option<u64>,
    downloaded_from: Option<RawText>,
    signed_by: Option<RawText>,
    what: Option<Trace>,
    name: Option<RawText>,
    name_original_bytes: Option<u64>,
    command: Option<RawText>,
    command_original_bytes: Option<u64>,
    suspicious: Option<bool>,
    tool: Option<ToolName>,
    assistant: Option<ToolName>,
    found: Option<bool>,
    browser: Option<BrowserName>,
    id: Option<ExtensionId>,
    origin: Option<Origin>,
    sees_all: Option<bool>,
    trap: Option<Trap>,
    file: Option<FilePath>,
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
            seals,
        } = wire;
        if version < Version::V3 && !seals.is_empty() {
            return Err(ValidationError::InvalidValue {
                field: "seals",
                reason: "they are not part of tw.event/2",
            });
        }
        if version < Version::V3 && category == Category::File && target.script.is_some() {
            return Err(ValidationError::InvalidValue {
                field: "target.script",
                reason: "in a file event, it is not part of tw.event/2",
            });
        }
        if version < Version::V3 && target.own_network.is_some() {
            return Err(ValidationError::InvalidValue {
                field: "target.own_network",
                reason: "it is not part of tw.event/2",
            });
        }
        if seals.len() > Seal::MOST {
            return Err(ValidationError::InvalidValue {
                field: "seals",
                reason: "there are too many",
            });
        }
        if version == Version::V1 && !matches!(category, Category::Process | Category::File) {
            return Err(ValidationError::CategoryNotInVersion {
                category,
                schema: version.as_str(),
            });
        }
        if version == Version::V2 && matches!(category, Category::Control | Category::Extension) {
            return Err(ValidationError::CategoryNotInVersion {
                category,
                schema: version.as_str(),
            });
        }
        if version < Version::V6 && matches!(category, Category::Skill | Category::Package) {
            return Err(ValidationError::CategoryNotInVersion {
                category,
                schema: version.as_str(),
            });
        }
        if version == Version::V1 && target.says_how_it_started() {
            return Err(ValidationError::InvalidValue {
                field: "target.uid",
                reason: "how a program started is not part of tw.event/1",
            });
        }
        if version == Version::V1 && target.secret.is_some() {
            return Err(ValidationError::InvalidValue {
                field: "target.secret",
                reason: "it is not part of tw.event/1",
            });
        }
        if version == Version::V1 && target.scrambled.is_some() {
            return Err(ValidationError::InvalidValue {
                field: "target.scrambled",
                reason: "it is not part of tw.event/1",
            });
        }
        if version < Version::V4 && target.work.is_some() {
            return Err(ValidationError::InvalidValue {
                field: "target.work",
                reason: "it came with tw.event/4",
            });
        }
        if version < Version::V4 && target.pid.is_some() {
            return Err(ValidationError::InvalidValue {
                field: "target.pid",
                reason: "it came with tw.event/4",
            });
        }
        if version < Version::V4 && target.input.is_some() {
            return Err(ValidationError::InvalidValue {
                field: "target.input",
                reason: "it came with tw.event/4",
            });
        }
        for (field, is_there) in [
            ("target.downloaded_from", target.downloaded_from.is_some()),
            ("target.signed_by", target.signed_by.is_some()),
        ] {
            if version < Version::V5 && is_there {
                return Err(ValidationError::InvalidValue {
                    field,
                    reason: "it came with tw.event/5",
                });
            }
        }
        if version < Version::V6 && target.assistant.is_some() {
            return Err(ValidationError::InvalidValue {
                field: "target.assistant",
                reason: "it came with tw.event/6",
            });
        }
        if target.what.is_some_and(|what| version < what.since()) {
            return Err(ValidationError::InvalidValue {
                field: "target.what",
                reason: "this one came with a later version of the schema",
            });
        }
        if target.secret.is_some_and(|secret| version < secret.since()) {
            return Err(ValidationError::InvalidValue {
                field: "target.secret",
                reason: "this one came with a later version of the schema",
            });
        }
        let body = match (category, actor) {
            (Category::Log, None) => Body::Log(target.into_log()?),
            (Category::FileChange, None) => Body::FileChange(target.into_file_change()?),
            (Category::WebRequest, None) => Body::WebRequest(target.into_web_request()?),
            (Category::Device, None) => Body::Device(target.into_device()?),
            (Category::Extension, None) => Body::Extension(target.into_extension()?),
            (Category::System, None) => Body::System(target.into_system()?),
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
            seals,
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
            Some(None) if version != Version::V1 => None,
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
    fn fields(&self) -> [(&'static str, bool); 70] {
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
            ("target.service", self.service.is_some()),
            ("target.outcome", self.outcome.is_some()),
            ("target.user", self.user.is_some()),
            (
                "target.user_original_bytes",
                self.user_original_bytes.is_some(),
            ),
            ("target.method", self.method.is_some()),
            ("target.source_ip", self.source_ip.is_some()),
            ("target.source_port", self.source_port.is_some()),
            ("target.record", self.record.is_some()),
            (
                "target.record_original_bytes",
                self.record_original_bytes.is_some(),
            ),
            ("target.before", self.before.is_some()),
            ("target.after", self.after.is_some()),
            ("target.log", self.log.is_some()),
            ("target.verb", self.verb.is_some()),
            ("target.uri", self.uri.is_some()),
            (
                "target.uri_original_bytes",
                self.uri_original_bytes.is_some(),
            ),
            ("target.status", self.status.is_some()),
            ("target.user_agent", self.user_agent.is_some()),
            (
                "target.user_agent_original_bytes",
                self.user_agent_original_bytes.is_some(),
            ),
            ("target.sign", self.sign.is_some()),
            ("target.size", self.size.is_some()),
            ("target.fallback", self.fallback.is_some()),
            ("target.vendor_id", self.vendor_id.is_some()),
            ("target.product_id", self.product_id.is_some()),
            ("target.vendor", self.vendor.is_some()),
            ("target.product", self.product.is_some()),
            ("target.serial", self.serial.is_some()),
            ("target.is", self.is.is_some()),
            ("target.new", self.new.is_some()),
            ("target.port", self.port.is_some()),
            ("target.secret", self.secret.is_some()),
            ("target.scrambled", self.scrambled.is_some()),
            ("target.privilege", self.privilege.is_some()),
            ("target.protocol", self.protocol.is_some()),
            ("target.address", self.address.is_some()),
            ("target.port_number", self.port_number.is_some()),
            ("target.program", self.program.is_some()),
            ("target.uid", self.uid.is_some()),
            ("target.pid", self.pid.is_some()),
            ("target.script", self.script.is_some()),
            ("target.fileless", self.fileless.is_some()),
            ("target.gained_root", self.gained_root.is_some()),
            ("target.own_network", self.own_network.is_some()),
            ("target.remote_ip", self.remote_ip.is_some()),
            ("target.remote_port", self.remote_port.is_some()),
            ("target.work", self.work.is_some()),
            ("target.input", self.input.is_some()),
            (
                "target.input_original_bytes",
                self.input_original_bytes.is_some(),
            ),
            ("target.downloaded_from", self.downloaded_from.is_some()),
            ("target.signed_by", self.signed_by.is_some()),
            ("target.what", self.what.is_some()),
            ("target.name", self.name.is_some()),
            (
                "target.name_original_bytes",
                self.name_original_bytes.is_some(),
            ),
            ("target.command", self.command.is_some()),
            (
                "target.command_original_bytes",
                self.command_original_bytes.is_some(),
            ),
            ("target.suspicious", self.suspicious.is_some()),
            ("target.tool", self.tool.is_some()),
            ("target.assistant", self.assistant.is_some()),
            ("target.found", self.found.is_some()),
            ("target.browser", self.browser.is_some()),
            ("target.id", self.id.is_some()),
            ("target.origin", self.origin.is_some()),
            ("target.sees_all", self.sees_all.is_some()),
            ("target.trap", self.trap.is_some()),
            ("target.file", self.file.is_some()),
        ]
    }

    /// Whether a field of [`Start`] is there.
    fn says_how_it_started(&self) -> bool {
        self.uid.is_some()
            || self.pid.is_some()
            || self.script.is_some()
            || self.fileless.is_some()
            || self.gained_root.is_some()
            || self.own_network.is_some()
            || self.remote_ip.is_some()
            || self.remote_port.is_some()
            || self.work.is_some()
            || self.input.is_some()
            || self.downloaded_from.is_some()
            || self.signed_by.is_some()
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
                        "target.uid",
                        "target.script",
                        "target.fileless",
                        "target.pid",
                        "target.gained_root",
                        "target.own_network",
                        "target.remote_ip",
                        "target.remote_port",
                        "target.work",
                        "target.input",
                        "target.input_original_bytes",
                        "target.downloaded_from",
                        "target.signed_by",
                    ],
                )?;
                let remote = match (self.remote_ip, self.remote_port) {
                    (None, None) => None,
                    (None, Some(_)) => return Err(missing("target.remote_ip")),
                    (Some(ip), port) => Some(Remote::new(canonical("target.remote_ip", ip)?, port)),
                };
                let start = Start {
                    uid: self.uid,
                    pid: number(self.pid)?,
                    script: self.script,
                    fileless: flag("target.fileless", self.fileless)?,
                    gained_root: flag("target.gained_root", self.gained_root)?,
                    own_network: flag("target.own_network", self.own_network)?,
                    remote,
                    work: self.work,
                    input: cut(
                        category,
                        "target.input",
                        self.input,
                        self.input_original_bytes,
                    )?,
                    downloaded_from: address("target.downloaded_from", self.downloaded_from)?,
                    signed_by: address("target.signed_by", self.signed_by)?,
                };
                if start.signed_by.is_some() && start.downloaded_from.is_none() {
                    return Err(missing("target.downloaded_from"));
                }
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
                Ok(Target::Process(ProcessTarget { exe, argv, start }))
            }
            Category::File => {
                self.allow_only(
                    category,
                    &[
                        "target.path",
                        "target.secret",
                        "target.scrambled",
                        "target.script",
                        "target.assistant",
                    ],
                )?;
                Ok(Target::File(FileTarget {
                    path: self.path.ok_or_else(|| missing("target.path"))?,
                    secret: self.secret,
                    scrambled: flag("target.scrambled", self.scrambled)?,
                    script: self.script,
                    assistant: self.assistant,
                }))
            }
            Category::Authentication => {
                self.allow_only(
                    category,
                    &[
                        "target.service",
                        "target.outcome",
                        "target.user",
                        "target.user_original_bytes",
                        "target.method",
                        "target.source_ip",
                        "target.source_port",
                    ],
                )?;
                let source = match (self.source_ip, self.source_port) {
                    (None, None) => None,
                    (None, Some(_)) => return Err(missing("target.source_ip")),
                    (Some(ip), port) => Some(remote(ip, port)?),
                };
                let user = self.user.ok_or_else(|| missing("target.user"))?;
                Ok(Target::Authentication(AuthenticationTarget {
                    service: self.service.ok_or_else(|| missing("target.service"))?,
                    outcome: self.outcome.ok_or_else(|| missing("target.outcome"))?,
                    user: UserName::decoded(user, self.user_original_bytes)?,
                    method: self.method,
                    source,
                }))
            }
            Category::Port => {
                self.allow_only(
                    category,
                    &[
                        "target.protocol",
                        "target.address",
                        "target.port_number",
                        "target.new",
                    ],
                )?;
                let address = self.address.ok_or_else(|| missing("target.address"))?;
                Ok(Target::Port(PortTarget {
                    protocol: self.protocol.ok_or_else(|| missing("target.protocol"))?,
                    address: canonical("target.address", address)?,
                    number: self
                        .port_number
                        .ok_or_else(|| missing("target.port_number"))?,
                    is_new: flag("target.new", self.new)?,
                }))
            }
            Category::Connection => {
                self.allow_only(
                    category,
                    &[
                        "target.protocol",
                        "target.program",
                        "target.remote_ip",
                        "target.remote_port",
                        "target.new",
                    ],
                )?;
                let ip = self.remote_ip.ok_or_else(|| missing("target.remote_ip"))?;
                Ok(Target::Connection(ConnectionTarget {
                    protocol: self.protocol.ok_or_else(|| missing("target.protocol"))?,
                    program: self.program.ok_or_else(|| missing("target.program"))?,
                    ip: canonical("target.remote_ip", ip)?,
                    port: self
                        .remote_port
                        .ok_or_else(|| missing("target.remote_port"))?,
                    is_new: flag("target.new", self.new)?,
                }))
            }
            Category::Control => {
                self.allow_only(category, &["target.tool", "target.new", "target.found"])?;
                Ok(Target::Control(ControlTarget {
                    tool: self.tool.ok_or_else(|| missing("target.tool"))?,
                    is_new: flag("target.new", self.new)?,
                    is_found: flag("target.found", self.found)?,
                }))
            }
            Category::Skill => {
                self.allow_only(category, &["target.path", "target.trap", "target.file"])?;
                Ok(Target::Skill(SkillTarget {
                    path: self.path.ok_or_else(|| missing("target.path"))?,
                    trap: self.trap.ok_or_else(|| missing("target.trap"))?,
                    file: self.file.ok_or_else(|| missing("target.file"))?,
                }))
            }
            Category::Package => {
                self.allow_only(
                    category,
                    &["target.name", "target.path", "target.trap", "target.file"],
                )?;
                let name = self.name.ok_or_else(|| missing("target.name"))?;
                if name.is_empty() || name.len() > PackageTarget::LONGEST {
                    return Err(ValidationError::InvalidValue {
                        field: "target.name",
                        reason: "a package has a name, and a short one",
                    });
                }
                Ok(Target::Package(PackageTarget {
                    name,
                    path: self.path.ok_or_else(|| missing("target.path"))?,
                    trap: self.trap.ok_or_else(|| missing("target.trap"))?,
                    file: self.file.ok_or_else(|| missing("target.file"))?,
                }))
            }
            // Without an actor, these have a function of their own: with one, they come here.
            Category::Log
            | Category::FileChange
            | Category::WebRequest
            | Category::Device
            | Category::Extension
            | Category::System => Err(ValidationError::UnexpectedField {
                category,
                field: "actor",
            }),
        }
    }

    /// Builds the change of a file, refusing every other field.
    fn into_file_change(self) -> Result<FileChange, ValidationError> {
        let category = Category::FileChange;
        self.allow_only(
            category,
            &[
                "target.path",
                "target.before",
                "target.after",
                "target.privilege",
            ],
        )?;
        let missing = |field| ValidationError::MissingField { category, field };
        let change = match (self.before, self.after) {
            (None, Some(after)) => Change::Created { after },
            (Some(before), None) => Change::Deleted { before },
            (Some(before), Some(after)) => Change::Modified { before, after },
            (None, None) => return Err(missing("target.after")),
        };
        Ok(FileChange {
            path: self.path.ok_or_else(|| missing("target.path"))?,
            change,
            privilege: self.privilege,
        })
    }

    /// Builds a web request, refusing every other field.
    fn into_web_request(self) -> Result<WebRequest, ValidationError> {
        let category = Category::WebRequest;
        self.allow_only(
            category,
            &[
                "target.log",
                "target.source_ip",
                "target.verb",
                "target.uri",
                "target.uri_original_bytes",
                "target.status",
                "target.user_agent",
                "target.user_agent_original_bytes",
                "target.sign",
                "target.size",
                "target.fallback",
            ],
        )?;
        let missing = |field| ValidationError::MissingField { category, field };
        let ip = self.source_ip.ok_or_else(|| missing("target.source_ip"))?;
        let uri = self.uri.ok_or_else(|| missing("target.uri"))?;
        let user_agent = match (self.user_agent, self.user_agent_original_bytes) {
            (None, None) => None,
            (None, Some(_)) => return Err(missing("target.user_agent")),
            (Some(text), original) => Some(CutText::decoded("target.user_agent", text, original)?),
        };
        Ok(WebRequest {
            log: self.log.ok_or_else(|| missing("target.log"))?,
            source: remote(ip, None)?,
            verb: self.verb,
            uri: CutText::decoded("target.uri", uri, self.uri_original_bytes)?,
            status: self
                .status
                .ok_or_else(|| missing("target.status"))
                .and_then(status)?,
            user_agent,
            sign: self.sign,
            size: self.size,
            is_fallback: flag("target.fallback", self.fallback)?,
        })
    }

    /// Builds a device, refusing every other field.
    fn into_device(self) -> Result<Device, ValidationError> {
        let category = Category::Device;
        self.allow_only(
            category,
            &[
                "target.vendor_id",
                "target.product_id",
                "target.vendor",
                "target.product",
                "target.serial",
                "target.is",
                "target.new",
                "target.port",
            ],
        )?;
        let missing = |field| ValidationError::MissingField { category, field };
        for (field, text) in [
            ("target.vendor", &self.vendor),
            ("target.product", &self.product),
            ("target.serial", &self.serial),
        ] {
            let len = text.as_ref().map_or(0, RawText::len);
            if len > Device::MAX_TEXT {
                return Err(ValidationError::TooLong {
                    field,
                    len,
                    max: Device::MAX_TEXT,
                });
            }
        }
        Ok(Device {
            port: self.port.ok_or_else(|| missing("target.port"))?,
            vendor_id: self.vendor_id.ok_or_else(|| missing("target.vendor_id"))?,
            product_id: self
                .product_id
                .ok_or_else(|| missing("target.product_id"))?,
            vendor: self.vendor,
            product: self.product,
            serial: self.serial,
            kinds: self.is.ok_or_else(|| missing("target.is"))?,
            is_new: flag("target.new", self.new)?,
        })
    }

    /// Builds an extension, refusing every other field.
    fn into_extension(self) -> Result<Extension, ValidationError> {
        let category = Category::Extension;
        self.allow_only(
            category,
            &[
                "target.browser",
                "target.id",
                "target.name",
                "target.origin",
                "target.sees_all",
                "target.path",
            ],
        )?;
        let missing = |field| ValidationError::MissingField { category, field };
        let len = self.name.as_ref().map_or(0, RawText::len);
        if len > Extension::MAX_NAME {
            return Err(ValidationError::TooLong {
                field: "target.name",
                len,
                max: Extension::MAX_NAME,
            });
        }
        Ok(Extension {
            browser: self.browser.ok_or_else(|| missing("target.browser"))?,
            id: self.id.ok_or_else(|| missing("target.id"))?,
            name: self.name,
            origin: self.origin.ok_or_else(|| missing("target.origin"))?,
            sees_all: flag("target.sees_all", self.sees_all)?,
            path: self.path.ok_or_else(|| missing("target.path"))?,
        })
    }

    /// Builds what happened to the system, refusing every other field.
    fn into_system(self) -> Result<SystemChange, ValidationError> {
        let category = Category::System;
        self.allow_only(
            category,
            &[
                "target.what",
                "target.name",
                "target.name_original_bytes",
                "target.exe",
                "target.pid",
                "target.command",
                "target.command_original_bytes",
                "target.user",
                "target.user_original_bytes",
                "target.suspicious",
            ],
        )?;
        let missing = |field| ValidationError::MissingField { category, field };
        let user = match (self.user, self.user_original_bytes) {
            (None, None) => None,
            (None, Some(_)) => return Err(missing("target.user")),
            (Some(user), original) => Some(UserName::decoded(user, original)?),
        };
        let name: Option<SystemName> =
            cut(category, "target.name", self.name, self.name_original_bytes)?;
        let command: Option<CommandLine> = cut(
            category,
            "target.command",
            self.command,
            self.command_original_bytes,
        )?;
        Ok(SystemChange {
            what: self.what.ok_or_else(|| missing("target.what"))?,
            name,
            exe: self.exe,
            pid: number(self.pid)?,
            command,
            user,
            is_suspicious: flag("target.suspicious", self.suspicious)?,
        })
    }

    /// Builds the record of a log event, refusing every other field.
    fn into_log(self) -> Result<LogRecord, ValidationError> {
        let category = Category::Log;
        self.allow_only(
            category,
            &[
                "target.record",
                "target.record_original_bytes",
                "target.log",
            ],
        )?;
        let record = self.record.ok_or(ValidationError::MissingField {
            category,
            field: "target.record",
        })?;
        let record = match self.record_original_bytes {
            None => LogRecord::new(record),
            Some(original) => LogRecord::with_original_bytes(record, original).ok_or(
                ValidationError::InconsistentTruncation {
                    field: "record",
                    reason: "the record kept is not what a cut of `record_original_bytes` bytes leaves",
                },
            )?,
        };
        Ok(match self.log {
            Some(log) => record.read_from(log),
            None => record,
        })
    }
}

/// A text that may be cut, with how long it was.
fn cut<const MAX: usize>(
    category: Category,
    field: &'static str,
    text: Option<RawText>,
    original: Option<u64>,
) -> Result<Option<CutText<MAX>>, ValidationError> {
    match (text, original) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err(ValidationError::MissingField { category, field }),
        (Some(text), original) => CutText::decoded(field, text, original).map(Some),
    }
}

/// The number of a process: 0 is that of none.
fn number(pid: Option<u32>) -> Result<Option<u32>, ValidationError> {
    if pid == Some(0) {
        return Err(ValidationError::InvalidValue {
            field: "target.pid",
            reason: "no program has the number 0",
        });
    }
    Ok(pid)
}

/// An address, or the name of who signed: neither empty nor longer than what is kept.
fn address(field: &'static str, text: Option<RawText>) -> Result<Option<RawText>, ValidationError> {
    match &text {
        Some(text) if text.is_empty() => Err(ValidationError::InvalidValue {
            field,
            reason: "it is empty",
        }),
        Some(text) if text.len() > MAX_ADDRESS => Err(ValidationError::TooLong {
            field,
            len: text.len(),
            max: MAX_ADDRESS,
        }),
        _ => Ok(text),
    }
}

/// The network end at `ip`.
fn remote(ip: IpAddr, port: Option<u16>) -> Result<Remote, ValidationError> {
    Ok(Remote::new(canonical("target.source_ip", ip)?, port))
}

/// One host, one spelling: the IPv4-mapped form is refused on input.
fn canonical(field: &'static str, ip: IpAddr) -> Result<IpAddr, ValidationError> {
    if ip.to_canonical() != ip {
        return Err(ValidationError::InvalidValue {
            field,
            reason: "an IPv4-mapped address must be written as IPv4",
        });
    }
    Ok(ip)
}

/// Something that is so, or is left out: it has one spelling.
fn flag(field: &'static str, value: Option<bool>) -> Result<bool, ValidationError> {
    match value {
        Some(false) => Err(ValidationError::InvalidValue {
            field,
            reason: "it is left out when it is not so",
        }),
        value => Ok(value.is_some()),
    }
}

/// The status of an answer, of at most three digits.
fn status(status: u16) -> Result<u16, ValidationError> {
    if status > WebRequest::MAX_STATUS {
        return Err(ValidationError::InvalidValue {
            field: "target.status",
            reason: "a status has at most three digits",
        });
    }
    Ok(status)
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
    #[serde(skip_serializing_if = "<[Seal]>::is_empty")]
    seals: &'a [Seal],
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
            seals: &event.seals,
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
    service: Option<&'a Keyword>,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<Outcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<&'a RawText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_original_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    method: Option<&'a Keyword>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_ip: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    record: Option<&'a RawText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    record_original_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    before: Option<&'a FileState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    after: Option<&'a FileState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    log: Option<&'a FilePath>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verb: Option<&'a Verb>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uri: Option<&'a RawText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uri_original_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_agent: Option<&'a RawText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_agent_original_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sign: Option<Sign>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fallback: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vendor_id: Option<DeviceId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    product_id: Option<DeviceId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vendor: Option<&'a RawText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    product: Option<&'a RawText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    serial: Option<&'a RawText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    is: Option<&'a DeviceKinds>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<&'a Keyword>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret: Option<Secret>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scrambled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    privilege: Option<Privilege>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol: Option<Protocol>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    port_number: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    program: Option<&'a FilePath>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    script: Option<&'a FilePath>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fileless: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gained_root: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    own_network: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_ip: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    work: Option<Work>,
    #[serde(skip_serializing_if = "Option::is_none")]
    input: Option<&'a RawText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    input_original_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    downloaded_from: Option<&'a RawText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_by: Option<&'a RawText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    what: Option<Trace>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a RawText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name_original_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    command: Option<&'a RawText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    command_original_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    suspicious: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool: Option<&'a ToolName>,
    #[serde(skip_serializing_if = "Option::is_none")]
    assistant: Option<&'a ToolName>,
    #[serde(skip_serializing_if = "Option::is_none")]
    found: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    browser: Option<&'a BrowserName>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a ExtensionId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<Origin>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sees_all: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trap: Option<Trap>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<&'a FilePath>,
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
                    uid: process.start.uid,
                    pid: process.start.pid,
                    script: process.start.script.as_ref(),
                    fileless: process.start.fileless.then_some(true),
                    gained_root: process.start.gained_root.then_some(true),
                    own_network: process.start.own_network.then_some(true),
                    remote_ip: process.start.remote.map(|remote| remote.ip()),
                    remote_port: process.start.remote.and_then(|remote| remote.port()),
                    work: process.start.work,
                    input: process.start.input.as_ref().map(CutText::text),
                    input_original_bytes: process
                        .start
                        .input
                        .as_ref()
                        .and_then(CutText::original_bytes),
                    downloaded_from: process.start.downloaded_from.as_ref(),
                    signed_by: process.start.signed_by.as_ref(),
                    ..Self::default()
                }
            }
            Body::Act {
                target: Target::File(file),
                ..
            } => Self {
                path: Some(&file.path),
                secret: file.secret,
                scrambled: file.scrambled.then_some(true),
                script: file.script.as_ref(),
                assistant: file.assistant.as_ref(),
                ..Self::default()
            },
            Body::Act {
                target: Target::Authentication(auth),
                ..
            } => Self {
                service: Some(&auth.service),
                outcome: Some(auth.outcome),
                user: Some(auth.user.name()),
                user_original_bytes: auth.user.original_bytes(),
                method: auth.method.as_ref(),
                source_ip: auth.source.map(|source| source.ip()),
                source_port: auth.source.and_then(|source| source.port()),
                ..Self::default()
            },
            Body::Act {
                target: Target::Port(port),
                ..
            } => Self {
                protocol: Some(port.protocol),
                address: Some(port.address),
                port_number: Some(port.number),
                new: port.is_new.then_some(true),
                ..Self::default()
            },
            Body::Act {
                target: Target::Connection(connection),
                ..
            } => Self {
                protocol: Some(connection.protocol),
                program: Some(&connection.program),
                remote_ip: Some(connection.ip),
                remote_port: Some(connection.port),
                new: connection.is_new.then_some(true),
                ..Self::default()
            },
            Body::Act {
                target: Target::Control(control),
                ..
            } => Self {
                tool: Some(&control.tool),
                new: control.is_new.then_some(true),
                found: control.is_found.then_some(true),
                ..Self::default()
            },
            Body::Act {
                target: Target::Package(package),
                ..
            } => Self {
                name: Some(&package.name),
                path: Some(&package.path),
                trap: Some(package.trap),
                file: Some(&package.file),
                ..Self::default()
            },
            Body::Act {
                target: Target::Skill(skill),
                ..
            } => Self {
                path: Some(&skill.path),
                trap: Some(skill.trap),
                file: Some(&skill.file),
                ..Self::default()
            },
            Body::Log(log) => Self {
                record: Some(log.record()),
                record_original_bytes: log.original_bytes(),
                log: log.log(),
                ..Self::default()
            },
            Body::FileChange(file) => Self {
                path: Some(&file.path),
                before: file.change.before(),
                after: file.change.after(),
                privilege: file.privilege,
                ..Self::default()
            },
            Body::WebRequest(web) => Self {
                log: Some(&web.log),
                source_ip: Some(web.source.ip()),
                verb: web.verb.as_ref(),
                uri: Some(web.uri.text()),
                uri_original_bytes: web.uri.original_bytes(),
                status: Some(web.status),
                user_agent: web.user_agent.as_ref().map(CutText::text),
                user_agent_original_bytes: web
                    .user_agent
                    .as_ref()
                    .and_then(CutText::original_bytes),
                sign: web.sign,
                size: web.size,
                fallback: web.is_fallback.then_some(true),
                ..Self::default()
            },
            Body::Device(device) => Self {
                port: Some(&device.port),
                vendor_id: Some(device.vendor_id),
                product_id: Some(device.product_id),
                vendor: device.vendor.as_ref(),
                product: device.product.as_ref(),
                serial: device.serial.as_ref(),
                is: Some(&device.kinds),
                new: device.is_new.then_some(true),
                ..Self::default()
            },
            Body::Extension(extension) => Self {
                browser: Some(&extension.browser),
                id: Some(&extension.id),
                name: extension.name.as_ref(),
                origin: Some(extension.origin),
                sees_all: extension.sees_all.then_some(true),
                path: Some(&extension.path),
                ..Self::default()
            },
            Body::System(change) => Self {
                what: Some(change.what),
                name: change.name.as_ref().map(CutText::text),
                name_original_bytes: change.name.as_ref().and_then(CutText::original_bytes),
                exe: change.exe.as_ref(),
                pid: change.pid,
                command: change.command.as_ref().map(CutText::text),
                command_original_bytes: change.command.as_ref().and_then(CutText::original_bytes),
                user: change.user.as_ref().map(UserName::name),
                user_original_bytes: change.user.as_ref().and_then(UserName::original_bytes),
                suspicious: change.is_suspicious.then_some(true),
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
