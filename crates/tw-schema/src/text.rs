//! Bounded text types.
//!
//! Each type wraps a `String` that was checked when it was created, so code holding one never
//! needs to check it again. Lengths are counted in bytes, because bytes are what cost memory.
//!
//! Two families:
//! - text an attacker controls (paths, arguments, host names) accepts every character, since
//!   refusing a strange character would drop the event and let the attacker hide;
//! - identifiers Tracewarden itself chooses (`source`, `action`) have a small character set.

use crate::ValidationError;

/// Characters allowed in an identifier, with a description used in error messages.
struct Charset {
    description: &'static str,
    allows: fn(u8) -> bool,
}

/// Lowercase ASCII letters, digits, `.`, `_` and `-`.
const SOURCE_CHARSET: Charset = Charset {
    description: "lowercase ASCII letters, digits, '.', '_' and '-'",
    allows: |b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'),
};

/// Lowercase ASCII letters, digits and `_`.
const ACTION_CHARSET: Charset = Charset {
    description: "lowercase ASCII letters, digits and '_'",
    allows: |b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_',
};

/// Lowercase ASCII letters, digits, `.`, `_`, `-` and `/`.
const KEYWORD_CHARSET: Charset = Charset {
    description: "lowercase ASCII letters, digits, '.', '_', '-' and '/'",
    allows: |b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-' | b'/')
    },
};

/// Uppercase ASCII letters, `-` and `_`.
const VERB_CHARSET: Charset = Charset {
    description: "uppercase ASCII letters, '-' and '_'",
    allows: |b| b.is_ascii_uppercase() || matches!(b, b'-' | b'_'),
};

/// ASCII letters, digits, spaces and a few signs.
const TOOL_CHARSET: Charset = Charset {
    description: "ASCII letters, digits, spaces, '.', '_', '-', '(' and ')'",
    allows: |b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'_' | b'-' | b'(' | b')'),
};

/// What the stores of Chrome and of Firefox give: 32 letters, an address, or a number between braces.
const EXTENSION_CHARSET: Charset = Charset {
    description: "ASCII letters, digits, '.', '_', '-', '@', '{' and '}'",
    allows: |b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@' | b'{' | b'}'),
};

/// Checks one value against the rules of its type.
fn check(
    field: &'static str,
    value: &str,
    max: usize,
    allow_empty: bool,
    charset: Option<&Charset>,
) -> Result<(), ValidationError> {
    if value.is_empty() && !allow_empty {
        return Err(ValidationError::Empty { field });
    }
    if value.len() > max {
        return Err(ValidationError::TooLong {
            field,
            len: value.len(),
            max,
        });
    }
    if let Some(charset) = charset {
        // Checking bytes is enough: every allowed character is ASCII, and any byte of a
        // multi-byte UTF-8 character is >= 0x80, so it is refused.
        if !value.bytes().all(charset.allows) {
            return Err(ValidationError::InvalidCharacter {
                field,
                allowed: charset.description,
            });
        }
    }
    Ok(())
}

/// Returns the longest prefix of `value` that fits in `max` bytes without splitting a character.
pub(crate) fn prefix(value: &str, max: usize) -> &str {
    if value.len() <= max {
        return value;
    }
    // A UTF-8 character is at most 4 bytes, so this loop runs at most 3 times.
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

/// Defines a validated text type: the struct, its constructor and its serde support.
macro_rules! bounded_text {
    (
        $(#[$meta:meta])*
        $name:ident {
            field: $field:literal,
            max: $max:expr,
            allow_empty: $allow_empty:literal,
            charset: $charset:expr $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Deserialize)]
        #[serde(try_from = "String")]
        pub struct $name(String);

        impl $name {
            /// Maximum length, in bytes.
            pub const MAX_LEN: usize = $max;

            /// Checks `value` and wraps it.
            ///
            /// # Errors
            ///
            /// Returns a [`ValidationError`] if the value is longer than [`Self::MAX_LEN`]
            /// bytes, is empty when the type forbids it, or has a character outside the
            /// type's character set.
            pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
                let value = value.into();
                check($field, &value, Self::MAX_LEN, $allow_empty, $charset)?;
                Ok(Self(value))
            }

            /// Returns the text.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = ValidationError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }
    };
}

bounded_text! {
    /// Name of the host that observed the event, at most 253 bytes (the longest DNS name).
    ///
    /// Any character is accepted. Escape it before printing it to a terminal or a log.
    Hostname { field: "host", max: 253, allow_empty: false, charset: None }
}

bounded_text! {
    /// A file path, at most 4096 bytes (Linux `PATH_MAX`).
    ///
    /// Any character is accepted, including newlines and terminal escape sequences, because
    /// Linux file names may contain them. Escape it before printing it.
    FilePath { field: "path", max: 4096, allow_empty: false, charset: None }
}

bounded_text! {
    /// One command-line argument, at most 4096 bytes; may be empty.
    ///
    /// Any character is accepted. Use [`crate::Argv::truncating`] to build arguments from
    /// raw input of any size.
    Arg { field: "argv item", max: 4096, allow_empty: true, charset: None }
}

bounded_text! {
    /// Identifier of a container, at most 128 bytes.
    ContainerId { field: "container.id", max: 128, allow_empty: false, charset: None }
}

bounded_text! {
    /// Component that produced the event, such as `ebpf.exec`: at most 64 bytes of
    /// lowercase ASCII letters, digits, `.`, `_` and `-`.
    Source { field: "source", max: 64, allow_empty: false, charset: Some(&SOURCE_CHARSET) }
}

bounded_text! {
    /// What happened, such as `exec`: at most 32 bytes of lowercase ASCII letters, digits
    /// and `_`.
    Action { field: "action", max: 32, allow_empty: false, charset: Some(&ACTION_CHARSET) }
}

bounded_text! {
    /// A short word a trusted program chose, such as a PAM service (`sshd`) or an
    /// authentication method (`keyboard-interactive/pam`): at most 64 bytes of lowercase ASCII
    /// letters, digits, `.`, `_`, `-` and `/`.
    Keyword { field: "keyword", max: 64, allow_empty: false, charset: Some(&KEYWORD_CHARSET) }
}

bounded_text! {
    /// The name of a tool that lets someone control this machine from afar, such as `Quick Assist`: at most 64 bytes of ASCII letters, digits, spaces,
    /// `.`, `_`, `-`, `(` and `)`. We choose it.
    ToolName { field: "tool", max: 64, allow_empty: false, charset: Some(&TOOL_CHARSET) }
}

bounded_text! {
    /// The name of a browser, such as `Chrome`: at most 32 bytes, of the same characters as [`ToolName`]. We choose it.
    BrowserName { field: "target.browser", max: 32, allow_empty: false, charset: Some(&TOOL_CHARSET) }
}

bounded_text! {
    /// What a browser knows an extension by, such as `ddkjiahejlhfcafbddmgiahcphecmpfh` or `uBlock0@raymondhill.net`: at most 128 bytes of ASCII letters, digits,
    /// and `.`, `_`, `-`, `@`, `{` and `}`.
    ExtensionId { field: "target.id", max: 128, allow_empty: false, charset: Some(&EXTENSION_CHARSET) }
}

// Nothing in these needs to be escaped.
impl std::fmt::Display for BrowserName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::fmt::Display for ToolName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

bounded_text! {
    /// What a web request asks to do, such as `GET` or `VERSION-CONTROL`: at most 32 bytes of
    /// uppercase ASCII letters, `-` and `_`. A client chooses it.
    Verb { field: "target.verb", max: 32, allow_empty: false, charset: Some(&VERB_CHARSET) }
}

impl Arg {
    /// Wraps a value the caller already cut to [`Arg::MAX_LEN`] (used by argv truncation).
    pub(crate) fn from_prefix(value: &str) -> Self {
        debug_assert!(
            value.len() <= Self::MAX_LEN,
            "caller must cut the value first"
        );
        Self(value.to_owned())
    }
}

// Identifiers are restricted to safe ASCII, so printing them directly is harmless.
impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Display for Keyword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Display for Verb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Display for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests;
