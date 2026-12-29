//! Detection engine: rule evaluation, correlation and the provenance graph.
//!
//! This is a library so it can be tested without any privilege and reused by the
//! audit-only mode. It runs inside the unprivileged `tw-core` process and never touches
//! the system directly.
//!
//! Rules are TOML files in format `tw.rule/1`, `tw.rule/2` or `tw.rule/3` (see `docs/adr/0012-rule-format.md`, 0047 and 0057),
//! decoded strictly by [`Rule::from_toml`]; [`load_tree`] loads a whole rules folder.
//! [`RuleState`] runs a rule over events in arrival order, with windows for count rules.
//! Correlation and the provenance graph arrive in P3.

mod after;
pub mod allow;
pub mod approve;
mod cidr;
mod condition;
mod count;
mod error;
mod field;
mod meta;
pub mod profile;
mod rule;
mod sequence;
mod state;
mod together;
mod tree;

pub use after::{After, MAX_AFTER};
pub use cidr::Cidr;
pub use count::{Count, MAX_AT_LEAST, MAX_KEY_FIELDS, MAX_WITHIN, MIN_AT_LEAST};
pub use error::{Position, RuleError};
pub use meta::{LearnTopic, RuleId, Severity, Technique};
pub use rule::{MAX_CONDITIONS, MAX_LIST_ITEMS, MAX_RULE_FILE_BYTES, RULE_FORMATS, Rule};
pub use sequence::{MAX_RAISES, Sequence};
pub use state::{
    Again, Collected, CollectedValue, Counters, Did, Firing, KeyValue, MAX_AGE, MAX_AHEAD,
    MAX_COLLECTED, MAX_COLLECTED_BYTES, MAX_FIRING_EVENTS, MAX_KEYS, REPEAT_EVERY, REPORT_EVERY,
    RuleState, Signal, StateFull,
};
pub use together::Together;
pub use tree::{
    LoadedRule, MAX_RULE_FILES, PlainSource, TreeKind, TreeLoad, TreeSource, load_tree,
    load_tree_from,
};

/// Version of the event schema this engine understands.
pub const SUPPORTED_SCHEMA: &str = tw_schema::SCHEMA_VERSION;
