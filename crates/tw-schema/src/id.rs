//! Event identifiers.

use std::fmt;
use std::str::FromStr;

use ulid::Ulid;

use crate::ValidationError;

/// Unique identifier of an event: a ULID (128 bits, sortable by creation time).
///
/// Written in JSON as its 26-character Crockford base32 form, such as
/// `01JF7Q2X9M4K8T3V5B6N0P1R2S`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EventId(Ulid);

impl EventId {
    /// Creates a new identifier from the current time and random bits.
    #[must_use]
    pub fn generate() -> Self {
        Self(Ulid::generate())
    }

    /// Builds an identifier from its 128-bit value.
    #[must_use]
    pub fn from_u128(value: u128) -> Self {
        Self(Ulid(value))
    }

    /// Returns the 128-bit value of the identifier.
    #[must_use]
    pub fn as_u128(self) -> u128 {
        self.0.0
    }
}

impl fmt::Display for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl FromStr for EventId {
    type Err = ValidationError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ulid::from_string(value)
            .map(Self)
            .map_err(|_| ValidationError::InvalidEventId)
    }
}

impl serde::Serialize for EventId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for EventId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl serde::de::Visitor<'_> for Visitor {
            type Value = EventId;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an event ID (ULID string)")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<EventId, E> {
                value.parse().map_err(E::custom)
            }
        }

        // Reading a borrowed `&str` avoids allocating a String for every ID.
        deserializer.deserialize_str(Visitor)
    }
}
