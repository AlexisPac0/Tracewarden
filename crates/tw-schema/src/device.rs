//! Devices (`tw.event/2`): something was plugged into the machine, or unplugged (ADR 0020).
//!
//! What a device says of itself is only what it says: any number, any name. What it can do is what the
//! kernel lets it do. Nobody is named: a port does not know whose hand it was.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeMap as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{Keyword, RawText};

/// A device that was plugged in or unplugged.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Device {
    /// Where it is plugged in, as the kernel names it: `1-2`, or `1-2.4` behind a hub.
    pub port: Keyword,
    /// The number of its vendor.
    pub vendor_id: DeviceId,
    /// The number its vendor gave this model.
    pub product_id: DeviceId,
    /// The name of its vendor, if it says one. At most [`Device::MAX_TEXT`] bytes, as the others.
    pub vendor: Option<RawText>,
    /// The name of the model, if it says one.
    pub product: Option<RawText>,
    /// Its own number, if it says one: many models have none.
    pub serial: Option<RawText>,
    /// What it can do.
    pub kinds: DeviceKinds,
    /// Whether it was never seen on this machine: this vendor, model and serial number, able to do this.
    pub is_new: bool,
}

impl Device {
    /// Longest text a device may give, in bytes. USB allows 126 characters of UTF-16, 378 bytes at most.
    pub const MAX_TEXT: usize = 512;
}

/// The number of a vendor or of a model, written as four hexadecimal digits: `046d`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceId(u16);

impl DeviceId {
    /// Wraps the number.
    #[must_use]
    pub fn new(id: u16) -> Self {
        Self(id)
    }

    /// Reads four lowercase hexadecimal digits.
    #[must_use]
    pub fn from_hex(text: &str) -> Option<Self> {
        let digit = |byte: u8| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
        let is_id = text.len() == 4 && text.bytes().all(digit);
        is_id.then(|| u16::from_str_radix(text, 16).ok().map(Self))?
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04x}", self.0)
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({self})")
    }
}

impl Serialize for DeviceId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for DeviceId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::from_hex(&text).ok_or_else(|| {
            de::Error::custom("a device number is four lowercase hexadecimal digits")
        })
    }
}

/// Something a device can do. One device can do several: a mouse with buttons that type is also a
/// keyboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    /// Types keys.
    Keyboard,
    /// Moves the pointer.
    Pointer,
    /// Holds files.
    Storage,
    /// Is a network card.
    Network,
    /// Plays or records sound.
    Audio,
    /// Records pictures.
    Video,
    /// Gives more ports.
    Hub,
}

impl DeviceKind {
    /// Every kind.
    pub const ALL: [Self; 7] = [
        Self::Keyboard,
        Self::Pointer,
        Self::Storage,
        Self::Network,
        Self::Audio,
        Self::Video,
        Self::Hub,
    ];

    /// Its name, as in the JSON of an event.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Keyboard => "keyboard",
            Self::Pointer => "pointer",
            Self::Storage => "storage",
            Self::Network => "network",
            Self::Audio => "audio",
            Self::Video => "video",
            Self::Hub => "hub",
        }
    }
}

/// What a device can do, written in JSON as `{ "keyboard": true, "storage": true }`. Empty for a device of
/// another kind, such as a printer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceKinds(BTreeSet<DeviceKind>);

impl DeviceKinds {
    /// Whether the device can do this.
    #[must_use]
    pub fn contains(&self, kind: DeviceKind) -> bool {
        self.0.contains(&kind)
    }

    /// Each kind, in the order of [`DeviceKind::ALL`].
    pub fn iter(&self) -> impl Iterator<Item = DeviceKind> {
        self.0.iter().copied()
    }

    /// Whether the device can do all that `other` can.
    #[must_use]
    pub fn covers(&self, other: &Self) -> bool {
        self.0.is_superset(&other.0)
    }

    /// Adds what `other` can do.
    pub fn extend(&mut self, other: &Self) {
        self.0.extend(&other.0);
    }
}

impl FromIterator<DeviceKind> for DeviceKinds {
    fn from_iter<I: IntoIterator<Item = DeviceKind>>(kinds: I) -> Self {
        Self(kinds.into_iter().collect())
    }
}

impl Serialize for DeviceKinds {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for kind in &self.0 {
            map.serialize_entry(kind, &true)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for DeviceKinds {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KindsVisitor;

        impl<'de> Visitor<'de> for KindsVisitor {
            type Value = DeviceKinds;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("the kinds of a device, each `true`")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<DeviceKinds, A::Error> {
                let mut kinds = BTreeSet::new();
                while let Some((kind, is_one)) = map.next_entry::<DeviceKind, bool>()? {
                    // One spelling: what it cannot do is left out, and nothing is said twice.
                    if !is_one || !kinds.insert(kind) {
                        return Err(de::Error::custom("each kind is said once, and is `true`"));
                    }
                }
                Ok(DeviceKinds(kinds))
            }
        }

        deserializer.deserialize_map(KindsVisitor)
    }
}
