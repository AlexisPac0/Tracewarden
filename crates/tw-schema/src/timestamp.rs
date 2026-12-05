//! Event times.

use std::fmt;

use crate::ValidationError;

/// An instant in UTC with nanosecond precision.
///
/// Written in JSON in RFC 3339 form with a `Z` suffix, such as `2026-12-05T15:51:02.481Z`.
/// Decoding accepts any offset and converts it to UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize)]
#[serde(transparent)]
pub struct Timestamp(jiff::Timestamp);

impl Timestamp {
    /// The current time, from the system clock.
    #[must_use]
    pub fn now() -> Self {
        Self(jiff::Timestamp::now())
    }

    /// Builds a timestamp from nanoseconds since the Unix epoch.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::TimestampOutOfRange`] outside the years -9999 to 9999.
    pub fn from_unix_nanos(nanos: i128) -> Result<Self, ValidationError> {
        jiff::Timestamp::from_nanosecond(nanos)
            .map(Self)
            .map_err(|_| ValidationError::TimestampOutOfRange)
    }

    /// Nanoseconds since the Unix epoch.
    #[must_use]
    pub fn as_unix_nanos(self) -> i128 {
        self.0.as_nanosecond()
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl<'de> serde::Deserialize<'de> for Timestamp {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl serde::de::Visitor<'_> for Visitor {
            type Value = Timestamp;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an RFC 3339 timestamp")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Timestamp, E> {
                // The parser's own message is dropped on purpose: it names the field and
                // never quotes the input.
                value
                    .parse::<jiff::Timestamp>()
                    .map(Timestamp)
                    .map_err(|_| E::custom("`time` is not a valid RFC 3339 timestamp"))
            }
        }

        deserializer.deserialize_str(Visitor)
    }
}
