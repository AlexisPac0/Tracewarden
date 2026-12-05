//! Errors returned when a value does not satisfy the schema.

use crate::Category;

/// A value was refused because it breaks a rule of the schema.
///
/// Messages name the field and the limit but never repeat the refused value: it may be
/// attacker-controlled and huge, or carry control characters meant for a log or a terminal.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ValidationError {
    /// The field must not be empty.
    #[error("`{field}` must not be empty")]
    Empty {
        /// Name of the field, as written in JSON.
        field: &'static str,
    },

    /// The field is longer than its limit, in bytes.
    #[error("`{field}` is {len} bytes long, the maximum is {max}")]
    TooLong {
        /// Name of the field, as written in JSON.
        field: &'static str,
        /// Length of the refused value, in bytes.
        len: usize,
        /// Maximum length, in bytes.
        max: usize,
    },

    /// The field holds more items than allowed.
    #[error("`{field}` has {count} items, the maximum is {max}")]
    TooManyItems {
        /// Name of the field, as written in JSON.
        field: &'static str,
        /// Number of items in the refused value.
        count: usize,
        /// Maximum number of items.
        max: usize,
    },

    /// The field contains a character outside its allowed set.
    #[error("`{field}` may only contain {allowed}")]
    InvalidCharacter {
        /// Name of the field, as written in JSON.
        field: &'static str,
        /// Human-readable description of the allowed characters.
        allowed: &'static str,
    },

    /// Truncation metadata contradicts the data that was kept.
    #[error("argv truncation metadata is inconsistent: {reason}")]
    InconsistentTruncation {
        /// What does not add up.
        reason: &'static str,
    },

    /// The text is not a valid ULID.
    #[error("event ID is not a valid ULID")]
    InvalidEventId,

    /// The time is outside the supported range (years -9999 to 9999).
    #[error("timestamp is out of the supported range")]
    TimestampOutOfRange,

    /// A field the category requires is missing.
    #[error("category `{category}` requires `{field}`")]
    MissingField {
        /// Category of the event.
        category: Category,
        /// Path of the missing field, as written in JSON.
        field: &'static str,
    },

    /// A field is present that the category does not allow.
    #[error("`{field}` is not allowed for category `{category}`")]
    UnexpectedField {
        /// Category of the event.
        category: Category,
        /// Path of the field, as written in JSON.
        field: &'static str,
    },
}

/// Encoding or decoding an event as JSON failed.
///
/// The message describes the first problem found, with its line and column. Values from the
/// input are never echoed in full.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct JsonError(pub(crate) serde_json::Error);
