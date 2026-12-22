//! Errors returned when a value does not satisfy the schema.

use std::fmt;

use crate::Category;
use crate::escape::escaped;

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
    #[error("{field} truncation metadata is inconsistent: {reason}")]
    InconsistentTruncation {
        /// What was truncated: `argv` or `record`.
        field: &'static str,
        /// What does not add up.
        reason: &'static str,
    },

    /// The category does not exist in the schema version the event declares.
    #[error("category `{category}` is not part of {schema}")]
    CategoryNotInVersion {
        /// Category of the event.
        category: Category,
        /// The declared schema version, such as `tw.event/1`.
        schema: &'static str,
    },

    /// The value has the right type but breaks a rule of its field.
    #[error("`{field}` is invalid: {reason}")]
    InvalidValue {
        /// Path of the field, as written in JSON.
        field: &'static str,
        /// What is wrong with it.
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
/// The message describes the first problem found, with its line and column. serde_json quotes
/// input in some messages (an unknown key, an unexpected string), so the message is capped and
/// [`escaped`]: it is safe to log and to show in a terminal.
#[derive(Debug)]
pub struct JsonError(pub(crate) serde_json::Error);

/// Longest message shown, in characters, before it is cut with an ellipsis.
const MAX_MESSAGE_CHARS: usize = 300;

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = self.0.to_string();
        write!(f, "{}", escaped(&message).at_most(MAX_MESSAGE_CHARS))
    }
}

// No `source`: the inner error's message is the raw one this type exists to hide.
impl std::error::Error for JsonError {}

/// For other protocols that decode JSON, such as the local API (ADR 0010), so their errors are
/// escaped and capped the same way.
impl From<serde_json::Error> for JsonError {
    fn from(error: serde_json::Error) -> Self {
        Self(error)
    }
}

#[cfg(test)]
mod tests {
    use serde::de::Error as _;

    use super::JsonError;

    #[test]
    fn json_messages_are_escaped_and_cut_at_300_characters() {
        let shown = |message: String| JsonError(serde_json::Error::custom(message)).to_string();
        assert_eq!(shown("a\u{1b}b".to_owned()), r"a\u{1b}b");
        assert_eq!(shown("x".repeat(300)), "x".repeat(300));
        assert_eq!(shown("x".repeat(301)), format!("{}…", "x".repeat(300)));
    }
}
