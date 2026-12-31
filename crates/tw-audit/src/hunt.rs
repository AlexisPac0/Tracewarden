//! `tracewarden hunt` (TW-AUD-005, ADR 0041): is someone already inside?
//!
//! The audit says how well a machine is set up. This looks for what an intruder leaves: something that starts by itself and fetches a
//! program, a process that hides, a second root. What is honest on most machines is not a sign: a list that nobody reads finds nothing.
//!
//! As the audit, **it only reads**: it runs no program of a machine that may be compromised, opens no connection and changes nothing. What
//! is on the disk is looked for under a root, which can be the disk of another machine. What runs is looked for on this one only.

mod detour;
mod extensions;
#[cfg(unix)]
mod linux;
pub(crate) mod shell;
#[cfg(any(windows, test))]
mod windows;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tw_schema::alert::Severity;

#[cfg(unix)]
pub use linux::{begins, hunt};
#[cfg(windows)]
pub use windows::{begins, hunt};

/// Longest text shown of a line or of a command.
const MAX_SHOWN: usize = 160;

/// Most things kept for one sign. More of the same say nothing more.
const MAX_FOUND: usize = 200;

/// A sign that someone may be inside.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Sign {
    /// The feature of the catalogue it belongs to, such as `TW-EXE-009`.
    pub feature: &'static str,
    /// Its name, unique in the feature.
    pub check: &'static str,
    /// What it is, as a sentence.
    pub title: &'static str,
    /// How serious it is, if it is not honest.
    pub severity: Severity,
    /// Each place where it was found. They hold text of the machine's files: escape them before printing.
    pub found: Vec<String>,
    /// What it may mean.
    pub why: &'static str,
    /// When it is honest.
    pub honest: &'static str,
    /// What to do first.
    pub next: &'static str,
}

/// Something that starts by itself, and that no package installed. On Windows, that Microsoft did not sign.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Start {
    /// The file that says so. Escape it.
    pub place: String,
    /// What it runs. Escape it.
    pub runs: String,
    /// Who made it. Only Windows says it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub made_by: Option<Maker>,
}

/// Something that starts by itself, as [`Start`], and where exactly: for whoever sets it aside (ADR 0063).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Begin {
    /// Where it is said.
    pub at: At,
    /// What it runs.
    pub runs: String,
}

/// Where something that starts by itself is said.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum At {
    /// A unit of systemd, or a file that changes one: its path.
    Unit(String),
    /// A file that is there for this only: a shortcut, a script that is run with others.
    File(String),
    /// One line of a file that holds other things.
    Line {
        /// The path of the file.
        file: String,
        /// The line, without the spaces around it.
        line: String,
    },
    /// A value of the registry, whose key starts with `HKLM\` or `HKU\`.
    Value {
        /// The key.
        key: String,
        /// The name of the value, empty for the default one.
        name: String,
    },
    /// A planned task of Windows: `\Folder\Name`.
    Task(String),
    /// A service of Windows, by its short name.
    Service(String),
    /// Somewhere else, in words.
    Other(String),
}

impl At {
    /// The file that says it, if there is one.
    #[must_use]
    pub fn file(&self) -> Option<&str> {
        match self {
            Self::Unit(path) | Self::File(path) | Self::Line { file: path, .. } => Some(path),
            _ => None,
        }
    }
}

/// All that starts by itself, and that no package installed. See [`begins`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Beginnings {
    /// Each of them.
    pub found: Vec<Begin>,
    /// What could not be looked at, and why.
    pub unknown: Vec<String>,
}

/// Who made a program, by its signature. The first to look at come first.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Maker {
    /// Nobody signed it, or someone that Windows does not know.
    Nobody,
    /// The file is not there any more.
    Gone,
    /// It runs a command, or a file that was not found: nothing to look at.
    Unknown,
    /// This one did. Escape it.
    Known(String),
}

/// A key that opens an account of this machine over SSH.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Key {
    /// The file that holds it. Escape it.
    pub place: String,
    /// Its kind and its comment, which often names a machine. Escape it.
    pub key: String,
}

/// What came out of a hunt.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Hunted {
    /// The signs, the most serious first.
    pub signs: Vec<Sign>,
    /// What could not be looked at, and why.
    pub unknown: Vec<String>,
    /// What starts by itself and that no package installed, for its owner to recognise.
    pub starts: Vec<Start>,
    /// The keys that open this machine, for its owner to recognise.
    pub keys: Vec<Key>,
    /// On Windows, what the antivirus was told not to look at, for its owner to recognise.
    pub unwatched: Vec<String>,
    /// How many files that make something start were read.
    pub start_files: u64,
    /// How many programs were compared with their packages.
    pub programs: u64,
    /// How many processes were looked at.
    pub processes: u64,
    /// How many files of the disk were looked at.
    pub files: u64,
    /// On Windows, how many things that start by themselves were looked at.
    pub begins: u64,
    /// On Windows, how many files had their signature checked.
    pub signatures: u64,
}

/// What a sign says whatever it finds (see [`Sign`]).
#[derive(Debug, Clone, Copy)]
struct Kind {
    feature: &'static str,
    check: &'static str,
    title: &'static str,
    severity: Severity,
    why: &'static str,
    honest: &'static str,
    next: &'static str,
}

/// What is found as the hunt goes.
#[derive(Debug, Default)]
struct Notes {
    signs: BTreeMap<(&'static str, &'static str), Sign>,
    done: Hunted,
    /// All that starts by itself, whoever made it.
    #[cfg(unix)]
    begins: Vec<Begin>,
}

impl Notes {
    fn sign(&mut self, kind: &Kind, found: String) {
        let sign = self.signs.entry((kind.feature, kind.check));
        let sign = sign.or_insert_with(|| Sign {
            feature: kind.feature,
            check: kind.check,
            title: kind.title,
            severity: kind.severity,
            found: Vec::new(),
            why: kind.why,
            honest: kind.honest,
            next: kind.next,
        });
        if sign.found.len() < MAX_FOUND && !sign.found.contains(&found) {
            sign.found.push(found);
        }
    }

    fn unknown(&mut self, what: String) {
        if !self.done.unknown.contains(&what) {
            self.done.unknown.push(what);
        }
    }

    fn finish(self) -> Hunted {
        let mut hunted = self.done;
        hunted.signs = self.signs.into_values().collect();
        // Stable: those of the same severity stay grouped by feature.
        hunted
            .signs
            .sort_by_key(|sign| std::cmp::Reverse(sign.severity));
        // What nobody signed comes first.
        let rank = |start: &Start| match start.made_by {
            None | Some(Maker::Nobody) => 0,
            Some(Maker::Gone | Maker::Unknown) => 1,
            Some(Maker::Known(_)) => 2,
        };
        hunted
            .starts
            .sort_by(|a, b| (rank(a), a).cmp(&(rank(b), b)));
        hunted.starts.dedup();
        hunted.unwatched.sort();
        hunted.unwatched.dedup();
        hunted.keys.sort();
        hunted.keys.dedup();
        hunted
    }
}

/// The start of `text`, and whether there is more.
pub(crate) fn shortened(text: &str) -> String {
    match text.char_indices().nth(MAX_SHOWN) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

/// `ssh-ed25519 …Vx3k al@laptop` for a line of `authorized_keys`, without its options.
fn key_shown(line: &str) -> String {
    let words: Vec<&str> = line.split_whitespace().collect();
    let is_kind = |word: &&str| {
        word.starts_with("ssh-") || word.starts_with("ecdsa-") || word.starts_with("sk-")
    };
    let Some(at) = words.iter().position(is_kind) else {
        return shortened(line);
    };
    let kind = words.get(at).copied().unwrap_or_default();
    let body = words.get(at + 1).copied().unwrap_or_default();
    let end = body
        .char_indices()
        .rev()
        .nth(7)
        .map_or(body, |(start, _)| &body[start..]);
    let comment = words.get(at + 2..).unwrap_or_default().join(" ");
    shortened(format!("{kind} …{end} {comment}").trim_end())
}
