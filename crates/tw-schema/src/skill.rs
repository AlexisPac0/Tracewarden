//! Skills of coding assistants (`tw.event/6`): a folder that tells one how to do something, and that looks like a trap (ADR 0067). What makes it so is said of packages
//! too (ADR 0070).

use serde::{Deserialize, Serialize};

use crate::FilePath;

/// Target of a `skill` event: a skill that arrived, or that runs one of its scripts. The actor is who wrote it, or what runs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SkillTarget {
    /// Its folder.
    pub path: FilePath,
    /// What makes it look like a trap: the worst, if there are several.
    pub trap: Trap,
    /// The file where this is.
    pub file: FilePath,
}

/// What makes a skill or a package look like a trap. The worst come first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trap {
    /// It is on the public list of those that are malicious.
    KnownMalicious,
    /// A script holds a program written in a code, takes it out and runs it.
    HiddenCode,
    /// It comes with packages that nothing installed: a script uses them, and nobody reads them.
    CarriedPackages,
    /// It has the assistant fetch a program and run it at once, as soon as it is read.
    FetchedAndRun,
    /// It has letters that an assistant reads and that nobody sees.
    UnseenText,
    /// It asks to run something as soon as it is installed.
    RunAtOnce,
    /// It comes with a program, which cannot be read as a script can.
    CarriedProgram,
}

impl Trap {
    /// Every kind.
    pub const ALL: [Self; 7] = [
        Self::KnownMalicious,
        Self::HiddenCode,
        Self::CarriedPackages,
        Self::FetchedAndRun,
        Self::UnseenText,
        Self::RunAtOnce,
        Self::CarriedProgram,
    ];

    /// Its name, as in the JSON of an event.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KnownMalicious => "known_malicious",
            Self::HiddenCode => "hidden_code",
            Self::CarriedPackages => "carried_packages",
            Self::FetchedAndRun => "fetched_and_run",
            Self::UnseenText => "unseen_text",
            Self::RunAtOnce => "run_at_once",
            Self::CarriedProgram => "carried_program",
        }
    }
}
