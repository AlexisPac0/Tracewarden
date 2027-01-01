//! Versioned event schema shared by every Tracewarden component.
//!
//! Every sensor normalises what it sees into one event format, `tw.event/<n>`, inspired by
//! OCSF so events can be exported to other tools. See `docs/adr/0003-event-schema.md`. Alerts,
//! what `tw-core` stores when a rule fires, have their own format, [`alert`] (ADR 0013).

/// Identifier of the event schema version produced by this build.
///
/// Bump the number on any breaking change and record the change in an ADR. Decoding also
/// reads every earlier version, each with its own rules, so old journals stay readable.
pub const SCHEMA_VERSION: &str = "tw.event/6";

/// Largest JSON encoding of a valid event, in bytes.
///
/// The worst case fills every size limit with control characters, which JSON writes as six
/// bytes each (`\u0001`); the largest, a log event with a 64 KiB record, encodes to about
/// 400 KiB (see `tests/size.rs`). Anything that
/// stores or receives encoded events (journal records, socket frames) refuses larger input
/// before decoding it.
pub const MAX_EVENT_JSON_BYTES: usize = 512 * 1024;

pub mod act;
pub mod alert;
pub mod approval;
mod argv;
mod auth;
mod connection;
mod control;
mod device;
mod error;
pub mod escape;
mod event;
mod extension;
mod file_change;
pub mod framing;
mod id;
mod log_record;
mod package;
mod port;
mod raw;
mod skill;
pub mod stopping;
mod system;
mod text;
mod timestamp;
mod web;
mod wire;

pub use argv::{Argv, ArgvTruncation};
pub use auth::{AUTH_PROGRAMS, AuthenticationTarget, Outcome, Remote, UserName};
pub use connection::ConnectionTarget;
pub use control::ControlTarget;
pub use device::{Device, DeviceId, DeviceKind, DeviceKinds};
pub use error::{JsonError, ValidationError};
pub use event::{
    Body, Category, Container, Event, Feed, FileTarget, KNOWN_START, MAX_ADDRESS, Process,
    ProcessTarget, Secret, Start, Target, UNKNOWN_ADDRESS, Work,
};
pub use extension::{Extension, Origin};
pub use file_change::{Change, FileChange, FileKind, FileMode, FileState, Privilege};
pub use id::EventId;
pub use log_record::LogRecord;
pub use package::PackageTarget;
pub use port::{PortTarget, Protocol};
pub use raw::RawText;
pub use skill::{SkillTarget, Trap};
pub use system::{CommandLine, SystemChange, SystemName, Trace};
pub use text::{
    Action, Arg, BrowserName, ContainerId, ExtensionId, FilePath, Hostname, Keyword, Source,
    ToolName, Verb,
};
pub use timestamp::Timestamp;
pub use web::{CutText, RequestUri, Sign, UserAgent, WebRequest};

#[cfg(test)]
mod tests {
    use super::SCHEMA_VERSION;

    #[test]
    fn schema_version_has_expected_shape() {
        let (name, version) = SCHEMA_VERSION.split_once('/').unwrap();
        assert_eq!(name, "tw.event");
        assert!(version.parse::<u32>().is_ok());
    }
}
