//! Detection engine: rule evaluation, correlation and the provenance graph.
//!
//! This is a library so it can be tested without any privilege and reused by the
//! audit-only mode. It runs inside the unprivileged `tw-core` process and never touches
//! the system directly.
//!
//! Rules are TOML files in format `tw.rule/1` (see `docs/adr/0012-rule-format.md`),
//! decoded strictly by [`Rule::from_toml`]. Correlation and the provenance graph arrive in P3.

mod condition;
mod error;
mod field;
mod meta;
mod rule;

pub use error::{Position, RuleError};
pub use meta::{LearnTopic, RuleId, Severity, Technique};
pub use rule::{MAX_CONDITIONS, MAX_LIST_ITEMS, MAX_RULE_FILE_BYTES, RULE_FORMAT, Rule};

/// Version of the event schema this engine understands.
pub const SUPPORTED_SCHEMA: &str = tw_schema::SCHEMA_VERSION;
