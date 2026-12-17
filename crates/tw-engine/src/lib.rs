//! Detection engine: rule evaluation, correlation and the provenance graph.
//!
//! This is a library so it can be tested without any privilege and reused by the
//! audit-only mode. It runs inside the unprivileged `tw-core` process and never touches
//! the system directly.
//!
//! Rules are TOML files in format `tw.rule/1` (see `docs/adr/0012-rule-format.md`),
//! decoded strictly by [`Rule::from_toml`]; [`load_tree`] loads a whole rules folder.
//! Correlation and the provenance graph arrive in P3.

mod condition;
mod count;
mod error;
mod field;
mod meta;
mod rule;
mod tree;

pub use count::{Count, MAX_AT_LEAST, MAX_KEY_FIELDS, MAX_WITHIN, MIN_AT_LEAST};
pub use error::{Position, RuleError};
pub use meta::{LearnTopic, RuleId, Severity, Technique};
pub use rule::{MAX_CONDITIONS, MAX_LIST_ITEMS, MAX_RULE_FILE_BYTES, RULE_FORMAT, Rule};
pub use tree::{LoadedRule, MAX_RULE_FILES, TreeKind, load_tree};

/// Version of the event schema this engine understands.
pub const SUPPORTED_SCHEMA: &str = tw_schema::SCHEMA_VERSION;
