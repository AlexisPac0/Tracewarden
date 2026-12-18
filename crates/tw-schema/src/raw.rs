//! Text as the system gave it: usually UTF-8, kept byte for byte when it is not.
//!
//! Linux names and log fields are bytes. A username an attacker sends over SSH may not be valid
//! UTF-8; replacing the bad bytes would change it silently, and two different names could then
//! look the same to a rule. [`RawText`] keeps the bytes. In JSON it is a string when the bytes
//! are valid UTF-8, and otherwise an array of byte values, the way `journalctl --output=json`
//! writes such fields. Each value has exactly one spelling: valid UTF-8 written as an array is
//! refused.

use std::fmt;

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ValidationError;

/// Bytes that are usually text, such as a username or a log record, at most
/// [`RawText::MAX_LEN`] bytes; may be empty.
///
/// Any byte is accepted. Escape the text before printing it to a terminal or a log.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RawText(Vec<u8>);

impl RawText {
    /// Maximum length, in bytes: 64 KiB, more than a journald record holds by default
    /// (`LineMax=48K`). A field may set a lower limit of its own.
    pub const MAX_LEN: usize = 64 * 1024;

    /// Checks the length of `bytes` and wraps them.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::TooLong`] if there are more than [`Self::MAX_LEN`] bytes.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, ValidationError> {
        let bytes = bytes.into();
        check_len(bytes.len())?;
        Ok(Self(bytes))
    }

    /// Keeps at most [`Self::MAX_LEN`] bytes of `bytes`, and returns the original length if
    /// anything was cut (see [`cut`]).
    pub(crate) fn truncating(bytes: impl Into<Vec<u8>>) -> (Self, Option<u64>) {
        Self::truncating_to(bytes, Self::MAX_LEN)
    }

    /// Keeps at most `max` bytes of `bytes` (`max` is capped at [`Self::MAX_LEN`]), and returns
    /// the original length if anything was cut. Input that is valid UTF-8 as a whole is cut on a
    /// character boundary, so what is kept stays text; any other input is cut at exactly `max`
    /// bytes.
    #[must_use]
    pub fn truncating_to(bytes: impl Into<Vec<u8>>, max: usize) -> (Self, Option<u64>) {
        let (bytes, original) = cut(bytes.into(), max.min(Self::MAX_LEN));
        (Self(bytes), original)
    }

    /// The bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The text, if the bytes are valid UTF-8.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }

    /// Number of bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Whether `kept` is what [`cut`] leaves of an input of `original` bytes, with limit `max`.
///
/// A cut only happens past the limit. It keeps exactly `max` bytes, or, when the input is text,
/// backs off over the start of a character split by the limit: at most 3 bytes, since a UTF-8
/// character is at most 4. Decoding uses this so that a stored event cannot claim a cut that
/// never happened, such as 10 bytes kept of 100.
pub(crate) fn is_cut_of(kept: &RawText, original: u64, max: usize) -> bool {
    let len = kept.len();
    let what_the_cut_keeps = len == max || (kept.as_str().is_some() && len < max && len + 3 >= max);
    original > max as u64 && what_the_cut_keeps
}

/// Keeps at most `max` bytes of `bytes`, and returns the original length if anything was cut.
///
/// Input that is valid UTF-8 as a whole is cut on a character boundary, so what is kept stays
/// text. Any other input is cut at exactly `max` bytes: it is not text, and no character can be
/// split.
fn cut(mut bytes: Vec<u8>, max: usize) -> (Vec<u8>, Option<u64>) {
    if bytes.len() <= max {
        return (bytes, None);
    }
    let original = bytes.len() as u64;
    let mut end = max;
    if std::str::from_utf8(&bytes).is_ok() {
        // In valid UTF-8, a byte of the form 0b10xx_xxxx continues a character: back off to
        // the byte that starts it, at most 3 bytes away.
        while end > 0 && bytes[end] & 0xc0 == 0x80 {
            end -= 1;
        }
    }
    bytes.truncate(end);
    (bytes, Some(original))
}

fn check_len(len: usize) -> Result<(), ValidationError> {
    if len > RawText::MAX_LEN {
        return Err(ValidationError::TooLong {
            field: "raw text",
            len,
            max: RawText::MAX_LEN,
        });
    }
    Ok(())
}

impl Serialize for RawText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.as_str() {
            Some(text) => serializer.serialize_str(text),
            None => self.0.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for RawText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RawVisitor;

        impl<'de> Visitor<'de> for RawVisitor {
            type Value = RawText;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    f,
                    "a string, or an array of at most {} byte values for text that is not UTF-8",
                    RawText::MAX_LEN
                )
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<RawText, E> {
                RawText::new(value).map_err(E::custom)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<RawText, A::Error> {
                // The size hint comes from the input: never trust it beyond the limit.
                let hint = seq.size_hint().unwrap_or(0).min(RawText::MAX_LEN);
                let mut bytes = Vec::with_capacity(hint);
                while let Some(byte) = seq.next_element::<u8>()? {
                    if bytes.len() == RawText::MAX_LEN {
                        return Err(de::Error::custom(format_args!(
                            "raw text is longer than {} bytes",
                            RawText::MAX_LEN
                        )));
                    }
                    bytes.push(byte);
                }
                if std::str::from_utf8(&bytes).is_ok() {
                    return Err(de::Error::custom(
                        "raw text that is valid UTF-8 must be written as a string",
                    ));
                }
                Ok(RawText(bytes))
            }
        }

        deserializer.deserialize_any(RawVisitor)
    }
}
