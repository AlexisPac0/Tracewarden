//! File changes (`tw.event/2`): a watched file that is not as it was (ADR 0017).
//!
//! A sensor compares each file with what it was the last time it looked. It sees that something
//! changed, not who changed it: such an event has no actor, and says so instead of naming a
//! process that may have nothing to do with it.

use std::fmt;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::FilePath;
use crate::alert::Sha256;

/// A watched file that is not as it was.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileChange {
    /// Path of the file.
    pub path: FilePath,
    /// What it was and what it is.
    pub change: Change,
    /// The rights it gives to whoever runs it, if that is why it is told (ADR 0025).
    pub privilege: Option<Privilege>,
}

/// Rights that a program has, and whoever starts it does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Privilege {
    /// It runs as its owner.
    Setuid,
    /// It runs with its group.
    Setgid,
    /// It has some of the rights of root.
    Capabilities,
}

impl Privilege {
    /// Every kind.
    pub const ALL: [Self; 3] = [Self::Setuid, Self::Setgid, Self::Capabilities];

    /// Its name, as written in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Setuid => "setuid",
            Self::Setgid => "setgid",
            Self::Capabilities => "capabilities",
        }
    }
}

/// What happened to a file between two looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Change {
    /// It was not there.
    Created {
        /// What it is.
        after: FileState,
    },
    /// It is not there any more.
    Deleted {
        /// What it was.
        before: FileState,
    },
    /// It is not the same.
    Modified {
        /// What it was.
        before: FileState,
        /// What it is.
        after: FileState,
    },
}

impl Change {
    /// The `action` of an event about this change:
    ///
    /// - `create` and `delete`;
    /// - `modify`: another content, or another kind of file;
    /// - `attributes`: the same content, with another owner, group or mode;
    /// - `rewrite`: written again, the same. Something may have come and gone in between.
    #[must_use]
    pub fn action(&self) -> &'static str {
        match self {
            Self::Created { .. } => "create",
            Self::Deleted { .. } => "delete",
            Self::Modified { before, after } => {
                if before == after {
                    "rewrite"
                } else if before.content() == after.content() {
                    "attributes"
                } else {
                    "modify"
                }
            }
        }
    }

    /// What the file was; `None` if it was not there.
    #[must_use]
    pub fn before(&self) -> Option<&FileState> {
        match self {
            Self::Deleted { before } | Self::Modified { before, .. } => Some(before),
            Self::Created { .. } => None,
        }
    }

    /// What the file is; `None` if it is not there any more.
    #[must_use]
    pub fn after(&self) -> Option<&FileState> {
        match self {
            Self::Created { after } | Self::Modified { after, .. } => Some(after),
            Self::Deleted { .. } => None,
        }
    }
}

/// What a file is, without what it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileState {
    /// What kind of file it is.
    pub kind: FileKind,
    /// Hash of its content; for a link, of the path it leads to. `None` for anything else, and for
    /// a file too large to be read.
    #[serde(deserialize_with = "written")]
    pub sha256: Option<Sha256>,
    /// Its size, in bytes.
    pub size: u64,
    /// Who may do what with it.
    pub mode: FileMode,
    /// Its owner.
    pub uid: u32,
    /// Its group.
    pub gid: u32,
}

impl FileState {
    /// What makes the content: the rest is who may touch it.
    fn content(&self) -> (FileKind, Option<Sha256>, u64) {
        (self.kind, self.sha256, self.size)
    }
}

/// The key must be there, even when the value is `null`: one spelling for each state.
fn written<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Sha256>, D::Error> {
    Option::deserialize(deserializer)
}

/// Kind of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    /// An ordinary file.
    File,
    /// A folder.
    Folder,
    /// A symbolic link.
    Link,
    /// A pipe, a socket or a device.
    Other,
}

/// The permission bits of a file, with set-user-ID, set-group-ID and sticky. Written in octal, as
/// `chmod` takes them: `"0644"`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileMode(u16);

impl FileMode {
    /// The permission bits of `mode`, as `stat` gives it: the bits about the kind are left out.
    #[must_use]
    pub fn new(mode: u32) -> Self {
        // At most 12 bits: always fits.
        Self(u16::try_from(mode & 0o7777).unwrap_or(0))
    }

    /// The bits.
    #[must_use]
    pub fn bits(self) -> u32 {
        self.0.into()
    }
}

impl fmt::Display for FileMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04o}", self.0)
    }
}

impl fmt::Debug for FileMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FileMode({self})")
    }
}

impl Serialize for FileMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for FileMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ModeVisitor;

        impl Visitor<'_> for ModeVisitor {
            type Value = FileMode;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a mode of 4 octal digits, such as \"0644\"")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<FileMode, E> {
                let octal = text.len() == 4 && text.bytes().all(|b| (b'0'..=b'7').contains(&b));
                let bits = octal.then(|| u32::from_str_radix(text, 8).ok()).flatten();
                bits.map(FileMode::new)
                    .ok_or_else(|| E::invalid_value(de::Unexpected::Str("another text"), &self))
            }
        }

        deserializer.deserialize_str(ModeVisitor)
    }
}
