//! Errors returned when a value does not satisfy the schema.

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
}
