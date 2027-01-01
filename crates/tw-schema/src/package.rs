//! Packages of npm and of Python (`tw.event/6`): one that was just installed, and that is malicious or hides what it runs (ADR 0070).

use crate::{FilePath, RawText, Trap};

/// Target of a `package` event: a package that arrived. The actor is who wrote it: `npm`, `pip` or the like.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PackageTarget {
    /// Its name and its version, as its tool writes them: `chalk@5.6.1`, or `requests==2.32.5`. At most [`PackageTarget::LONGEST`] bytes.
    pub name: RawText,
    /// Its folder.
    pub path: FilePath,
    /// What is wrong with it.
    pub trap: Trap,
    /// The file where this is.
    pub file: FilePath,
}

impl PackageTarget {
    /// Longest name with its version, in bytes. npm takes 214 for a name.
    pub const LONGEST: usize = 512;
}
