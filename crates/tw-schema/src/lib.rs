//! Versioned event schema shared by every Tracewarden component.
//!
//! Every sensor normalises what it sees into one event format, `tw.event/<n>`, inspired by
//! OCSF so events can be exported to other tools. See `docs/adr/0003-event-schema.md`.

/// Identifier of the event schema version produced by this build.
///
/// Bump the number on any breaking change and record the change in an ADR.
pub const SCHEMA_VERSION: &str = "tw.event/1";

mod argv;
mod error;
mod event;
mod id;
mod text;
mod timestamp;
mod wire;

pub use argv::{Argv, ArgvTruncation};
pub use error::{JsonError, ValidationError};
pub use event::{Category, Container, Event, FileTarget, Process, ProcessTarget, Target};
pub use id::EventId;
pub use text::{Action, Arg, ContainerId, FilePath, Hostname, Source};
pub use timestamp::Timestamp;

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
