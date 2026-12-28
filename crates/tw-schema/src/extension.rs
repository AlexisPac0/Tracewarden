//! Extensions of a browser (`tw.event/3`): one was added, or now comes from elsewhere (ADR 0053).
//!
//! Nobody is named: the browser writes that it has a new one, and not who put it there.

use serde::{Deserialize, Serialize};

use crate::{BrowserName, ExtensionId, FilePath, RawText};

/// An extension that a browser has.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Extension {
    /// The browser, such as `Chrome`.
    pub browser: BrowserName,
    /// What the browser knows it by.
    pub id: ExtensionId,
    /// What it calls itself: at most [`Extension::MAX_NAME`] bytes, and anything it likes. `None` if the browser does not write it.
    pub name: Option<RawText>,
    /// Where it comes from.
    pub origin: Origin,
    /// Whether it reads, and can change, every page that is opened.
    pub sees_all: bool,
    /// The folder that it runs from, if it was not put with the others; otherwise the file where the browser writes which ones it has.
    pub path: FilePath,
}

impl Extension {
    /// Longest name, in bytes.
    pub const MAX_NAME: usize = 256;
}

/// Where an extension comes from, as its browser writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// The store of the browser: someone clicked on a button, there.
    Store,
    /// A folder of this machine, in developer mode. This is how a program adds one without the browser asking anything.
    Folder,
    /// A file that was opened, or a page that is no store.
    File,
    /// A rule for the browsers of this machine. The browser asks nothing, and does not let its user remove it.
    Policy,
    /// Another program of this machine.
    Program,
}

impl Origin {
    /// Every origin.
    pub const ALL: [Self; 5] = [
        Self::Store,
        Self::Folder,
        Self::File,
        Self::Policy,
        Self::Program,
    ];

    /// Its name, as in the JSON of an event.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::Folder => "folder",
            Self::File => "file",
            Self::Policy => "policy",
            Self::Program => "program",
        }
    }
}
