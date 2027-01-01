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
    Action, Body, BrowserName, Category, CommandLine, ContainerId, CutText, Device, DeviceId,
    DeviceKind, Event, ExtensionId, FileKind, FilePath, Hostname, Keyword, MAX_ADDRESS, Origin,
    Outcome, Privilege, RawText, RequestUri, Secret, Sign, Source, SystemName, Target, Trace, Trap,
    UserName, WebRequest, Work,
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
    TargetSecret,
    TargetScrambled,
    TargetAfterKind,
    TargetPrivilege,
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
    TargetVendorId,
    TargetProductId,
    TargetVendor,
    TargetProduct,
    TargetSerial,
    TargetNew,
    TargetIs(DeviceKind),
    TargetProtocol,
    TargetAddress,
    TargetPortNumber,
    TargetProgram,
    TargetUid,
    TargetScript,
    TargetFileless,
    TargetGainedRoot,
    TargetRemoteIp,
    TargetRemotePort,
    TargetWork,
    TargetDownloadedFrom,
    TargetSignedBy,
    TargetWhat,
    TargetName,
    TargetCommand,
    TargetSuspicious,
    TargetTool,
    TargetFound,
    TargetBrowser,
    TargetId,
    TargetOrigin,
    TargetSeesAll,
    TargetTrap,
    TargetFile,
    TargetAssistant,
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
    /// The number of a vendor or a model, compared as it is written.
    Id(DeviceId),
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
    pub(crate) const ALL: [Self; 63] = [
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
        Self::TargetSecret,
        Self::TargetScrambled,
        Self::TargetAfterKind,
        Self::TargetPrivilege,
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
        Self::TargetVendorId,
        Self::TargetProductId,
        Self::TargetVendor,
        Self::TargetProduct,
        Self::TargetSerial,
        Self::TargetNew,
        Self::TargetIs(DeviceKind::Keyboard),
        Self::TargetIs(DeviceKind::Pointer),
        Self::TargetIs(DeviceKind::Storage),
        Self::TargetIs(DeviceKind::Network),
        Self::TargetIs(DeviceKind::Audio),
        Self::TargetIs(DeviceKind::Video),
        Self::TargetIs(DeviceKind::Hub),
        Self::TargetProtocol,
        Self::TargetAddress,
        Self::TargetPortNumber,
        Self::TargetProgram,
        Self::TargetUid,
        Self::TargetScript,
        Self::TargetFileless,
        Self::TargetGainedRoot,
        Self::TargetRemoteIp,
        Self::TargetRemotePort,
        Self::TargetWork,
        Self::TargetDownloadedFrom,
        Self::TargetSignedBy,
        Self::TargetWhat,
        Self::TargetName,
        Self::TargetCommand,
        Self::TargetSuspicious,
        Self::TargetTool,
        Self::TargetFound,
        Self::TargetBrowser,
        Self::TargetId,
        Self::TargetOrigin,
        Self::TargetSeesAll,
        Self::TargetTrap,
        Self::TargetFile,
        Self::TargetAssistant,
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
            Self::TargetSecret => "target.secret",
            Self::TargetScrambled => "target.scrambled",
            Self::TargetAfterKind => "target.after.kind",
            Self::TargetPrivilege => "target.privilege",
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
            Self::TargetVendorId => "target.vendor_id",
            Self::TargetProductId => "target.product_id",
            Self::TargetVendor => "target.vendor",
            Self::TargetProduct => "target.product",
            Self::TargetSerial => "target.serial",
            Self::TargetNew => "target.new",
            Self::TargetProtocol => "target.protocol",
            Self::TargetAddress => "target.address",
            Self::TargetPortNumber => "target.port_number",
            Self::TargetProgram => "target.program",
            Self::TargetUid => "target.uid",
            Self::TargetScript => "target.script",
            Self::TargetFileless => "target.fileless",
            Self::TargetGainedRoot => "target.gained_root",
            Self::TargetRemoteIp => "target.remote_ip",
            Self::TargetRemotePort => "target.remote_port",
            Self::TargetWork => "target.work",
            Self::TargetDownloadedFrom => "target.downloaded_from",
            Self::TargetSignedBy => "target.signed_by",
            Self::TargetWhat => "target.what",
            Self::TargetName => "target.name",
            Self::TargetCommand => "target.command",
            Self::TargetSuspicious => "target.suspicious",
            Self::TargetTool => "target.tool",
            Self::TargetFound => "target.found",
            Self::TargetBrowser => "target.browser",
            Self::TargetId => "target.id",
            Self::TargetOrigin => "target.origin",
            Self::TargetSeesAll => "target.sees_all",
            Self::TargetTrap => "target.trap",
            Self::TargetFile => "target.file",
            Self::TargetAssistant => "target.assistant",
            Self::TargetIs(kind) => match kind {
                DeviceKind::Keyboard => "target.is.keyboard",
                DeviceKind::Pointer => "target.is.pointer",
                DeviceKind::Storage => "target.is.storage",
                DeviceKind::Network => "target.is.network",
                DeviceKind::Audio => "target.is.audio",
                DeviceKind::Video => "target.is.video",
                DeviceKind::Hub => "target.is.hub",
            },
        }
    }

    /// The field called `name`, if there is one.
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|field| field.name() == name)
    }

    /// Whether events of `category` have this field. A rule never reads `log` events; of the
    /// others, a `file_change`, a `web_request`, a `device`, an `extension` and a `system` have no actor.
    pub(crate) fn exists_in(self, category: Category) -> bool {
        match self {
            Self::TargetExe => matches!(category, Category::Process | Category::System),
            Self::TargetWhat | Self::TargetCommand | Self::TargetSuspicious => {
                category == Category::System
            }
            Self::TargetName => matches!(
                category,
                Category::System | Category::Extension | Category::Package
            ),
            Self::TargetBrowser | Self::TargetId | Self::TargetOrigin | Self::TargetSeesAll => {
                category == Category::Extension
            }
            Self::TargetScript => matches!(category, Category::Process | Category::File),
            Self::TargetUid
            | Self::TargetFileless
            | Self::TargetGainedRoot
            | Self::TargetWork
            | Self::TargetDownloadedFrom
            | Self::TargetSignedBy => category == Category::Process,
            Self::TargetRemoteIp => {
                matches!(category, Category::Process | Category::Connection)
            }
            Self::TargetProgram | Self::TargetRemotePort => category == Category::Connection,
            Self::TargetSecret | Self::TargetScrambled | Self::TargetAssistant => {
                category == Category::File
            }
            Self::TargetPath => matches!(
                category,
                Category::File
                    | Category::FileChange
                    | Category::Extension
                    | Category::Skill
                    | Category::Package
            ),
            Self::TargetAfterKind | Self::TargetPrivilege => category == Category::FileChange,
            Self::ActorPid | Self::ActorPpid | Self::ActorUid | Self::ActorExe => !matches!(
                category,
                Category::Log
                    | Category::FileChange
                    | Category::WebRequest
                    | Category::Device
                    | Category::Extension
                    | Category::System
            ),
            Self::TargetSourceIp => {
                matches!(category, Category::Authentication | Category::WebRequest)
            }
            Self::TargetUri | Self::TargetStatus | Self::TargetSign | Self::TargetFallback => {
                category == Category::WebRequest
            }
            Self::TargetVendorId
            | Self::TargetProductId
            | Self::TargetVendor
            | Self::TargetProduct
            | Self::TargetSerial
            | Self::TargetIs(_) => category == Category::Device,
            Self::TargetNew => matches!(
                category,
                Category::Device | Category::Port | Category::Connection | Category::Control
            ),
            Self::TargetTool | Self::TargetFound => category == Category::Control,
            Self::TargetTrap | Self::TargetFile => {
                matches!(category, Category::Skill | Category::Package)
            }
            Self::TargetProtocol => matches!(category, Category::Port | Category::Connection),
            Self::TargetAddress | Self::TargetPortNumber => category == Category::Port,
            Self::TargetService
            | Self::TargetMethod
            | Self::TargetOutcome
            | Self::TargetSourcePort => category == Category::Authentication,
            Self::TargetUser => {
                matches!(category, Category::Authentication | Category::System)
            }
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
                | Self::TargetPrivilege
                | Self::TargetSecret
                | Self::TargetAssistant
                | Self::TargetScrambled
                | Self::TargetMethod
                | Self::TargetSourceIp
                | Self::TargetSourcePort
                | Self::TargetSign
                | Self::TargetFallback
                | Self::TargetVendor
                | Self::TargetProduct
                | Self::TargetSerial
                | Self::TargetNew
                | Self::TargetIs(_)
                | Self::TargetUid
                | Self::TargetScript
                | Self::TargetFileless
                | Self::TargetGainedRoot
                | Self::TargetWork
                | Self::TargetDownloadedFrom
                | Self::TargetSignedBy
                | Self::TargetRemoteIp
                | Self::TargetName
                | Self::TargetCommand
                | Self::TargetSuspicious
                | Self::TargetFound
                | Self::TargetSeesAll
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
            Self::ActorExe
            | Self::TargetExe
            | Self::TargetPath
            | Self::TargetProgram
            | Self::TargetFile
            | Self::TargetScript => {
                Kind::Text(|v| FilePath::new(v).map(drop).map_err(|e| e.to_string()))
            }
            Self::TargetAfterKind => Kind::Text(|v| match v {
                "file" | "folder" | "link" | "other" => Ok(()),
                _ => Err("a kind of file is file, folder, link or other".to_owned()),
            }),
            Self::TargetPrivilege => Kind::Text(|v| {
                let mut names = Privilege::ALL.into_iter().map(Privilege::as_str);
                names.any(|name| name == v).then_some(()).ok_or_else(|| {
                    let names = Privilege::ALL.map(Privilege::as_str).join(", ");
                    format!("a privilege is one of {names}")
                })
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
            Self::ActorPid | Self::ActorPpid | Self::ActorUid | Self::TargetUid => {
                Kind::Integer(u32::MAX.into())
            }
            Self::TargetSourcePort | Self::TargetPortNumber | Self::TargetRemotePort => {
                Kind::Integer(u16::MAX.into())
            }
            Self::TargetSourceIp | Self::TargetAddress | Self::TargetRemoteIp => Kind::Ip,
            Self::TargetProtocol => Kind::Text(|v| match v {
                "tcp" | "udp" => Ok(()),
                _ => Err("a protocol is tcp or udp".to_owned()),
            }),
            // Any text up to what is kept of it.
            Self::TargetUri => Kind::Text(|v| {
                (v.len() <= RequestUri::MAX_LEN)
                    .then_some(())
                    .ok_or_else(|| format!("at most {} bytes are kept", RequestUri::MAX_LEN))
            }),
            Self::TargetDownloadedFrom | Self::TargetSignedBy => Kind::Text(|v| {
                (v.len() <= MAX_ADDRESS)
                    .then_some(())
                    .ok_or_else(|| format!("at most {MAX_ADDRESS} bytes are kept"))
            }),
            Self::TargetStatus => Kind::Integer(WebRequest::MAX_STATUS.into()),
            Self::TargetSecret => Kind::Text(|v| {
                let mut names = Secret::ALL.into_iter().map(Secret::as_str);
                names.any(|name| name == v).then_some(()).ok_or_else(|| {
                    let names = Secret::ALL.map(Secret::as_str).join(", ");
                    format!("a secret is one of {names}")
                })
            }),
            Self::TargetSign => Kind::Text(|v| {
                let mut names = Sign::ALL.into_iter().map(Sign::as_str);
                names.any(|name| name == v).then_some(()).ok_or_else(|| {
                    format!(
                        "a sign is one of {}",
                        Sign::ALL.map(Sign::as_str).join(", ")
                    )
                })
            }),
            Self::TargetFallback
            | Self::TargetNew
            | Self::TargetIs(_)
            | Self::TargetScrambled
            | Self::TargetFileless
            | Self::TargetGainedRoot
            | Self::TargetSuspicious
            | Self::TargetFound
            | Self::TargetSeesAll => Kind::Flag,
            Self::TargetBrowser => {
                Kind::Text(|v| BrowserName::new(v).map(drop).map_err(|e| e.to_string()))
            }
            Self::TargetId => {
                Kind::Text(|v| ExtensionId::new(v).map(drop).map_err(|e| e.to_string()))
            }
            Self::TargetOrigin => Kind::Text(|v| {
                let mut names = Origin::ALL.into_iter().map(Origin::as_str);
                names.any(|name| name == v).then_some(()).ok_or_else(|| {
                    let names = Origin::ALL.map(Origin::as_str).join(", ");
                    format!("an extension comes from one of {names}")
                })
            }),
            Self::TargetTrap => Kind::Text(|v| {
                let mut names = Trap::ALL.into_iter().map(Trap::as_str);
                names.any(|name| name == v).then_some(()).ok_or_else(|| {
                    let names = Trap::ALL.map(Trap::as_str).join(", ");
                    format!("what makes a skill a trap is one of {names}")
                })
            }),
            Self::TargetTool => Kind::Text(|v| {
                let mut names = tw_os::control::names();
                let is_one = names.any(|name| name == v);
                is_one.then_some(()).ok_or_else(|| {
                    "no tool in the list of `tw_os::control` has this name".to_owned()
                })
            }),
            Self::TargetAssistant => Kind::Text(|v| {
                let is_one = tw_os::assistants::names().any(|name| name == v);
                is_one.then_some(()).ok_or_else(|| {
                    "no assistant in the list of `tw_os::assistants` has this name".to_owned()
                })
            }),
            Self::TargetWork => Kind::Text(|v| {
                let mut names = Work::ALL.into_iter().map(Work::as_str);
                names.any(|name| name == v).then_some(()).ok_or_else(|| {
                    let names = Work::ALL.map(Work::as_str).join(", ");
                    format!("what a program does with the processor is one of {names}")
                })
            }),
            Self::TargetWhat => Kind::Text(|v| {
                let mut names = Trace::ALL.into_iter().map(Trace::as_str);
                names.any(|name| name == v).then_some(()).ok_or_else(|| {
                    let names = Trace::ALL.map(Trace::as_str).join(", ");
                    format!("what happened is one of {names}")
                })
            }),
            // Any text up to what is kept of it.
            Self::TargetName => Kind::Text(|v| {
                (v.len() <= SystemName::MAX_LEN)
                    .then_some(())
                    .ok_or_else(|| format!("at most {} bytes are kept", SystemName::MAX_LEN))
            }),
            Self::TargetCommand => Kind::Text(|v| {
                (v.len() <= CommandLine::MAX_LEN)
                    .then_some(())
                    .ok_or_else(|| format!("at most {} bytes are kept", CommandLine::MAX_LEN))
            }),
            Self::TargetVendorId | Self::TargetProductId => Kind::Text(|v| {
                DeviceId::from_hex(v).map(drop).ok_or_else(|| {
                    "a device number is four lowercase hexadecimal digits".to_owned()
                })
            }),
            Self::TargetVendor | Self::TargetProduct | Self::TargetSerial => Kind::Text(|v| {
                (v.len() <= Device::MAX_TEXT)
                    .then_some(())
                    .ok_or_else(|| format!("it is at most {} bytes", Device::MAX_TEXT))
            }),
        }
    }

    /// Whether whoever attempts the action chooses the field's value: anyone can try any
    /// username or connect from any port. An `[[except]]` on such a field must name exact
    /// values, or `prefix = "svc_"` would let an attacker avoid detection by trying `svc_root`.
    pub(crate) fn is_attacker_chosen(self) -> bool {
        matches!(
            self,
            Self::TargetUser
                | Self::TargetSourcePort
                | Self::TargetPortNumber
                | Self::TargetRemotePort
                | Self::TargetUri
                | Self::TargetVendor
                | Self::TargetProduct
                | Self::TargetSerial
                | Self::TargetName
                | Self::TargetCommand
                | Self::TargetId
        )
    }

    /// Whether `prefix` applies to the field.
    pub(crate) fn prefix_use(self) -> PrefixUse {
        match self {
            Self::Source
            | Self::TargetUser
            | Self::TargetUri
            | Self::TargetVendor
            | Self::TargetProduct
            | Self::TargetSerial
            | Self::TargetName
            | Self::TargetCommand => PrefixUse::Text,
            Self::ActorExe
            | Self::TargetExe
            | Self::TargetPath
            | Self::TargetProgram
            | Self::TargetFile
            | Self::TargetScript => PrefixUse::Path,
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
        let device = match &event.body {
            Body::Device(device) => Some(device),
            _ => None,
        };
        let extension = match &event.body {
            Body::Extension(extension) => Some(extension),
            _ => None,
        };
        let system = match &event.body {
            Body::System(change) => Some(change),
            _ => None,
        };
        let port = match event.target() {
            Some(Target::Port(port)) => Some(port),
            _ => None,
        };
        let connection = match event.target() {
            Some(Target::Connection(connection)) => Some(connection),
            _ => None,
        };
        let control = match event.target() {
            Some(Target::Control(control)) => Some(control),
            _ => None,
        };
        let skill = match event.target() {
            Some(Target::Skill(skill)) => Some(skill),
            _ => None,
        };
        let package = match event.target() {
            Some(Target::Package(package)) => Some(package),
            _ => None,
        };
        let start = match event.target() {
            Some(Target::Process(target)) => Some(&target.start),
            _ => None,
        };
        let file = match event.target() {
            Some(Target::File(file)) => Some(file),
            _ => None,
        };
        fn said(text: Option<&RawText>) -> Option<Value<'_>> {
            text.map(|text| Value::Bytes(text.as_bytes()))
        }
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
                _ => system
                    .and_then(|s| s.exe.as_ref())
                    .map(|exe| text(exe.as_ref())),
            },
            Self::TargetPath => match &event.body {
                Body::Act {
                    target: Target::File(target),
                    ..
                } => Some(text(target.path.as_ref())),
                Body::FileChange(file) => Some(text(file.path.as_ref())),
                Body::Extension(extension) => Some(text(extension.path.as_ref())),
                _ => skill
                    .map(|skill| &skill.path)
                    .or(package.map(|package| &package.path))
                    .map(|path| text(path.as_ref())),
            },
            Self::TargetSecret => match event.target() {
                Some(Target::File(target)) => target.secret.map(|secret| text(secret.as_str())),
                _ => None,
            },
            Self::TargetAssistant => file
                .and_then(|file| file.assistant.as_ref())
                .map(|name| text(name.as_str())),
            Self::TargetScrambled => match event.target() {
                Some(Target::File(target)) => target.scrambled.then_some(Value::True),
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
            Self::TargetPrivilege => match &event.body {
                Body::FileChange(file) => file.privilege.map(|privilege| text(privilege.as_str())),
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
            Self::TargetUser => login
                .map(|t| &t.user)
                .or(system.and_then(|s| s.user.as_ref()))
                .map(|user| Value::Bytes(user.name().as_bytes())),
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
            Self::TargetVendorId => device.map(|d| Value::Id(d.vendor_id)),
            Self::TargetProductId => device.map(|d| Value::Id(d.product_id)),
            Self::TargetVendor => said(device.and_then(|d| d.vendor.as_ref())),
            Self::TargetProduct => said(device.and_then(|d| d.product.as_ref())),
            Self::TargetSerial => said(device.and_then(|d| d.serial.as_ref())),
            Self::TargetNew => device
                .map(|d| d.is_new)
                .or(port.map(|p| p.is_new))
                .or(connection.map(|c| c.is_new))
                .or(control.map(|c| c.is_new))
                .filter(|is_new| *is_new)
                .map(|_| Value::True),
            Self::TargetProtocol => port
                .map(|p| p.protocol)
                .or(connection.map(|c| c.protocol))
                .map(|protocol| text(protocol.as_str())),
            Self::TargetAddress => port.map(|p| Value::Ip(p.address)),
            Self::TargetPortNumber => port.map(|p| Value::Integer(p.number.into())),
            Self::TargetProgram => connection.map(|c| text(c.program.as_ref())),
            Self::TargetUid => start
                .and_then(|s| s.uid)
                .map(|uid| Value::Integer(uid.into())),
            Self::TargetScript => start
                .map(|s| &s.script)
                .or_else(|| file.map(|file| &file.script))
                .and_then(Option::as_ref)
                .map(|path| text(path.as_ref())),
            Self::TargetFileless => start.filter(|s| s.fileless).map(|_| Value::True),
            Self::TargetGainedRoot => start.filter(|s| s.gained_root).map(|_| Value::True),
            Self::TargetWork => start
                .and_then(|start| start.work)
                .map(|work| Value::Bytes(work.as_str().as_bytes())),
            Self::TargetDownloadedFrom => start
                .and_then(|start| start.downloaded_from.as_ref())
                .map(|address| Value::Bytes(address.as_bytes())),
            Self::TargetSignedBy => start
                .and_then(|start| start.signed_by.as_ref())
                .map(|name| Value::Bytes(name.as_bytes())),
            Self::TargetRemoteIp => start
                .and_then(|s| s.remote)
                .map(|r| r.ip())
                .or(connection.map(|c| c.ip))
                .map(Value::Ip),
            Self::TargetRemotePort => connection.map(|c| Value::Integer(c.port.into())),
            Self::TargetWhat => system.map(|s| text(s.what.as_str())),
            Self::TargetName => said(
                extension
                    .and_then(|e| e.name.as_ref())
                    .or_else(|| system.and_then(|s| s.name.as_ref()).map(CutText::text))
                    .or(package.map(|package| &package.name)),
            ),
            Self::TargetTrap => skill
                .map(|skill| skill.trap)
                .or(package.map(|package| package.trap))
                .map(|trap| text(trap.as_str())),
            Self::TargetFile => skill
                .map(|skill| &skill.file)
                .or(package.map(|package| &package.file))
                .map(|file| text(file.as_ref())),
            Self::TargetBrowser => extension.map(|e| text(e.browser.as_str())),
            Self::TargetId => extension.map(|e| text(e.id.as_str())),
            Self::TargetOrigin => extension.map(|e| text(e.origin.as_str())),
            Self::TargetSeesAll => extension.filter(|e| e.sees_all).map(|_| Value::True),
            Self::TargetCommand => said(system.and_then(|s| s.command.as_ref()).map(CutText::text)),
            Self::TargetSuspicious => system.filter(|s| s.is_suspicious).map(|_| Value::True),
            Self::TargetTool => control.map(|c| text(c.tool.as_str())),
            Self::TargetFound => control.filter(|c| c.is_found).map(|_| Value::True),
            Self::TargetIs(kind) => device
                .filter(|d| d.kinds.contains(kind))
                .map(|_| Value::True),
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
