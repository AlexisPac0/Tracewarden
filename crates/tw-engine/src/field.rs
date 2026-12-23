//! The event fields a rule can test, named as in the event's JSON.
//!
//! The list is closed: a name outside it is an error when the rule is loaded. Reading a field
//! is an exhaustive `match` on [`Field`], so a field the schema drops cannot be forgotten here.
//! Not exposed on purpose: `target.record` (rules never read log lines, ADR 0011),
//! `target.argv` (needs list semantics, with the first process rules), and the event's `id`,
//! `time` and `caused_by`.

use std::fmt;
use std::net::IpAddr;

use tw_schema::{
    Action, Body, Category, ContainerId, Event, FileKind, FilePath, Hostname, Keyword, Outcome,
    RequestUri, Sign, Source, Target, UserName, WebRequest,
};

/// Every `source` starting with this is the sensor talking about itself (the heartbeat):
/// rules never see those events.
pub(crate) const SENSOR_SOURCE_PREFIX: &str = "tw-sensor.";

/// A field of an event that a rule can test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Field {
    Source,
    Action,
    Host,
    ContainerId,
    ActorPid,
    ActorPpid,
    ActorUid,
    ActorExe,
    TargetExe,
    TargetPath,
    TargetAfterKind,
    TargetService,
    TargetMethod,
    TargetOutcome,
    TargetUser,
    TargetSourceIp,
    TargetSourcePort,
    TargetUri,
    TargetStatus,
    TargetSign,
    TargetFallback,
}

/// The value of a field in one event, borrowed from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Value<'e> {
    /// Text or bytes, compared byte for byte.
    Bytes(&'e [u8]),
    /// A number.
    Integer(u64),
    /// An address, never IPv4-mapped IPv6 (ADR 0011).
    Ip(IpAddr),
    /// Something that is so; when it is not, the event does not have the field.
    True,
}

/// What values a field holds, and so which values a rule may compare it with.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Kind {
    /// Text, valid only if the check accepts it: the same check as the event schema's, so a
    /// value no event can hold is refused.
    Text(fn(&str) -> Result<(), String>),
    /// A number from 0 to the maximum.
    Integer(u64),
    /// An IP address.
    Ip,
    /// Only there when it is true: a rule can ask whether it is, with `present`.
    Flag,
}

/// Whether `prefix` applies to a field; `suffix` applies only to a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrefixUse {
    /// No `prefix` on this field.
    Never,
    /// Any prefix.
    Text,
    /// A path: the prefix must end with `/`, or `/usr/bin` would also match `/usr/bin-evil`.
    Path,
}

impl Field {
    /// Every field, in the order error messages list them.
    pub(crate) const ALL: [Self; 21] = [
        Self::Source,
        Self::Action,
        Self::Host,
        Self::ContainerId,
        Self::ActorPid,
        Self::ActorPpid,
        Self::ActorUid,
        Self::ActorExe,
        Self::TargetExe,
        Self::TargetPath,
        Self::TargetAfterKind,
        Self::TargetService,
        Self::TargetMethod,
        Self::TargetOutcome,
        Self::TargetUser,
        Self::TargetSourceIp,
        Self::TargetSourcePort,
        Self::TargetUri,
        Self::TargetStatus,
        Self::TargetSign,
        Self::TargetFallback,
    ];

    /// The field's path in the event's JSON.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Action => "action",
            Self::Host => "host",
            Self::ContainerId => "container.id",
            Self::ActorPid => "actor.pid",
            Self::ActorPpid => "actor.ppid",
            Self::ActorUid => "actor.uid",
            Self::ActorExe => "actor.exe",
            Self::TargetExe => "target.exe",
            Self::TargetPath => "target.path",
            Self::TargetAfterKind => "target.after.kind",
            Self::TargetService => "target.service",
            Self::TargetMethod => "target.method",
            Self::TargetOutcome => "target.outcome",
            Self::TargetUser => "target.user",
            Self::TargetSourceIp => "target.source_ip",
            Self::TargetSourcePort => "target.source_port",
            Self::TargetUri => "target.uri",
            Self::TargetStatus => "target.status",
            Self::TargetSign => "target.sign",
            Self::TargetFallback => "target.fallback",
        }
    }

    /// The field called `name`, if there is one.
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|field| field.name() == name)
    }

    /// Whether events of `category` have this field. A rule never reads `log` events; of the
    /// others, a `file_change` and a `web_request` have no actor.
    pub(crate) fn exists_in(self, category: Category) -> bool {
        match self {
            Self::TargetExe => category == Category::Process,
            Self::TargetPath => matches!(category, Category::File | Category::FileChange),
            Self::TargetAfterKind => category == Category::FileChange,
            Self::ActorPid | Self::ActorPpid | Self::ActorUid | Self::ActorExe => !matches!(
                category,
                Category::Log | Category::FileChange | Category::WebRequest
            ),
            Self::TargetSourceIp => {
                matches!(category, Category::Authentication | Category::WebRequest)
            }
            Self::TargetUri | Self::TargetStatus | Self::TargetSign | Self::TargetFallback => {
                category == Category::WebRequest
            }
            Self::TargetService
            | Self::TargetMethod
            | Self::TargetOutcome
            | Self::TargetUser
            | Self::TargetSourcePort => category == Category::Authentication,
            _ => category != Category::Log,
        }
    }

    /// Whether an event of a category with this field may still lack it.
    pub(crate) fn is_optional(self) -> bool {
        matches!(
            self,
            Self::ContainerId
                | Self::ActorPpid
                | Self::TargetAfterKind
                | Self::TargetMethod
                | Self::TargetSourceIp
                | Self::TargetSourcePort
                | Self::TargetSign
                | Self::TargetFallback
        )
    }

    /// What values the field holds.
    pub(crate) fn kind(self) -> Kind {
        match self {
            Self::Source => Kind::Text(check_source),
            Self::Action => Kind::Text(|v| Action::new(v).map(drop).map_err(|e| e.to_string())),
            Self::Host => Kind::Text(|v| Hostname::new(v).map(drop).map_err(|e| e.to_string())),
            Self::ContainerId => {
                Kind::Text(|v| ContainerId::new(v).map(drop).map_err(|e| e.to_string()))
            }
            Self::ActorExe | Self::TargetExe | Self::TargetPath => {
                Kind::Text(|v| FilePath::new(v).map(drop).map_err(|e| e.to_string()))
            }
            Self::TargetAfterKind => Kind::Text(|v| match v {
                "file" | "folder" | "link" | "other" => Ok(()),
                _ => Err("a kind of file is file, folder, link or other".to_owned()),
            }),
            Self::TargetService | Self::TargetMethod => {
                Kind::Text(|v| Keyword::new(v).map(drop).map_err(|e| e.to_string()))
            }
            Self::TargetOutcome => Kind::Text(|v| match v {
                "success" | "failure" => Ok(()),
                _ => Err("`target.outcome` is success or failure".to_owned()),
            }),
            Self::TargetUser => {
                Kind::Text(|v| UserName::new(v).map(drop).map_err(|e| e.to_string()))
            }
            Self::ActorPid | Self::ActorPpid | Self::ActorUid => Kind::Integer(u32::MAX.into()),
            Self::TargetSourcePort => Kind::Integer(u16::MAX.into()),
            Self::TargetSourceIp => Kind::Ip,
            // Any text up to what is kept of it.
            Self::TargetUri => Kind::Text(|v| {
                (v.len() <= RequestUri::MAX_LEN)
                    .then_some(())
                    .ok_or_else(|| format!("at most {} bytes are kept", RequestUri::MAX_LEN))
            }),
            Self::TargetStatus => Kind::Integer(WebRequest::MAX_STATUS.into()),
            Self::TargetSign => Kind::Text(|v| {
                let mut names = Sign::ALL.into_iter().map(Sign::as_str);
                names.any(|name| name == v).then_some(()).ok_or_else(|| {
                    format!(
                        "a sign is one of {}",
                        Sign::ALL.map(Sign::as_str).join(", ")
                    )
                })
            }),
            Self::TargetFallback => Kind::Flag,
        }
    }

    /// Whether whoever attempts the action chooses the field's value: anyone can try any
    /// username or connect from any port. An `[[except]]` on such a field must name exact
    /// values, or `prefix = "svc_"` would let an attacker avoid detection by trying `svc_root`.
    pub(crate) fn is_attacker_chosen(self) -> bool {
        matches!(
            self,
            Self::TargetUser | Self::TargetSourcePort | Self::TargetUri
        )
    }

    /// Whether `prefix` applies to the field.
    pub(crate) fn prefix_use(self) -> PrefixUse {
        match self {
            Self::Source | Self::TargetUser | Self::TargetUri => PrefixUse::Text,
            Self::ActorExe | Self::TargetExe | Self::TargetPath => PrefixUse::Path,
            _ => PrefixUse::Never,
        }
    }

    /// The field's value in `event`; `None` when the event does not have it.
    pub(crate) fn value(self, event: &Event) -> Option<Value<'_>> {
        fn text(s: &str) -> Value<'_> {
            Value::Bytes(s.as_bytes())
        }
        let actor = event.actor();
        let login = match event.target() {
            Some(Target::Authentication(target)) => Some(target),
            _ => None,
        };
        let web = match &event.body {
            Body::WebRequest(web) => Some(web),
            _ => None,
        };
        match self {
            Self::Source => Some(text(event.source.as_ref())),
            Self::Action => Some(text(event.action.as_ref())),
            Self::Host => Some(text(event.host.as_ref())),
            Self::ContainerId => event.container.as_ref().map(|c| text(c.id.as_ref())),
            Self::ActorPid => actor.map(|p| Value::Integer(p.pid.into())),
            Self::ActorPpid => actor.and_then(|p| p.ppid).map(|n| Value::Integer(n.into())),
            Self::ActorUid => actor.map(|p| Value::Integer(p.uid.into())),
            Self::ActorExe => actor.map(|p| text(p.exe.as_ref())),
            Self::TargetExe => match event.target() {
                Some(Target::Process(target)) => Some(text(target.exe.as_ref())),
                _ => None,
            },
            Self::TargetPath => match &event.body {
                Body::Act {
                    target: Target::File(target),
                    ..
                } => Some(text(target.path.as_ref())),
                Body::FileChange(file) => Some(text(file.path.as_ref())),
                _ => None,
            },
            Self::TargetAfterKind => match &event.body {
                Body::FileChange(file) => file.change.after().map(|state| {
                    text(match state.kind {
                        FileKind::File => "file",
                        FileKind::Folder => "folder",
                        FileKind::Link => "link",
                        FileKind::Other => "other",
                    })
                }),
                _ => None,
            },
            Self::TargetService => login.map(|t| text(t.service.as_ref())),
            Self::TargetMethod => login
                .and_then(|t| t.method.as_ref())
                .map(|m| text(m.as_ref())),
            Self::TargetOutcome => login.map(|t| {
                text(match t.outcome {
                    Outcome::Success => "success",
                    Outcome::Failure => "failure",
                })
            }),
            Self::TargetUser => login.map(|t| Value::Bytes(t.user.name().as_bytes())),
            Self::TargetSourceIp => login
                .and_then(|t| t.source)
                .or(web.map(|w| w.source))
                .map(|s| Value::Ip(s.ip())),
            Self::TargetSourcePort => login
                .and_then(|t| t.source)
                .and_then(|s| s.port())
                .map(|port| Value::Integer(port.into())),
            Self::TargetUri => web.map(|w| Value::Bytes(w.uri.text().as_bytes())),
            Self::TargetStatus => web.map(|w| Value::Integer(w.status.into())),
            Self::TargetSign => web.and_then(|w| w.sign).map(|sign| text(sign.as_str())),
            Self::TargetFallback => web.filter(|w| w.is_fallback).map(|_| Value::True),
        }
    }

    /// The names of the fields events of `category` have, for error messages.
    pub(crate) fn names_in(category: Category) -> String {
        let names: Vec<&str> = Self::ALL
            .into_iter()
            .filter(|field| field.exists_in(category))
            .map(Self::name)
            .collect();
        names.join(", ")
    }
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A `source` value: valid for the schema, and not the sensor's own, which rules never see.
fn check_source(value: &str) -> Result<(), String> {
    Source::new(value).map_err(|error| error.to_string())?;
    if value.starts_with(SENSOR_SOURCE_PREFIX) {
        return Err(format!(
            "events whose source starts with {SENSOR_SOURCE_PREFIX} are the sensor's own \
             (heartbeats) and never reach rules"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
