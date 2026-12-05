//! Detection engine: rule evaluation, correlation and the provenance graph.
//!
//! This is a library so it can be tested without any privilege and reused by the
//! audit-only mode. It runs inside the unprivileged `tw-core` process and never touches
//! the system directly.
//!
//! Status: placeholder. YAML rules arrive in P1, correlation and the provenance graph in P3.

/// Version of the event schema this engine understands.
pub const SUPPORTED_SCHEMA: &str = tw_schema::SCHEMA_VERSION;
