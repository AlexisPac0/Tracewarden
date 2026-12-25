//! `tracewarden hunt` (TW-AUD-005, ADR 0041): is someone already inside?
//!
//! The audit says how well a machine is set up. This looks for what an intruder leaves: something that starts by itself and fetches a
//! program, a process that hides, a second root. What is honest on most machines is not a sign: a list that nobody reads finds nothing.
//!
//! As the audit, **it only reads**: it runs no program of a machine that may be compromised, opens no connection and changes nothing. What
//! is on the disk is looked for under a root, which can be the disk of another machine. What runs is looked for on this one only.

mod doors;
mod files;
mod kernel;
mod running;
mod shell;
mod startup;

use std::collections::BTreeMap;
use std::sync::atomic::AtomicU64;

use serde::Serialize;
use tw_schema::alert::Severity;

use crate::machine::Machine;
use crate::packages::{Owned, PackagesError};
use crate::tree::Tree;

/// Most files looked at in a folder. Anyone can fill one of their own.
const MAX_FILES: usize = 2000;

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

/// Something that starts by itself, and that no package installed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Start {
    /// The file that says so. Escape it.
    pub place: String,
    /// What it runs. Escape it.
    pub runs: String,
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
    /// How many files that make something start were read.
    pub start_files: u64,
    /// How many programs were compared with their packages.
    pub programs: u64,
    /// How many processes were looked at.
    pub processes: u64,
    /// How many files of the disk were looked at.
    pub files: u64,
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
        hunted.starts.sort();
        hunted.starts.dedup();
        hunted.keys.sort();
        hunted.keys.dedup();
        hunted
    }
}

/// What is looked at.
struct Place<'a> {
    machine: &'a Machine,
    tree: &'a Tree,
    /// Which files packages installed; `None` if nothing on this machine says it.
    owned: Option<&'a Owned>,
    homes: Vec<String>,
}

impl Place<'_> {
    /// Whether a package installed the file at `path`, once every link is followed. If nothing says it, what is in the folders of packages
    /// passes for theirs: not knowing is not a sign.
    fn is_owned(&self, path: &str) -> bool {
        let Some(owned) = self.owned else {
            let is_in = |folder: &&str| path.starts_with(*folder);
            return ["/usr/", "/bin/", "/sbin/", "/lib"].iter().any(is_in)
                && !path.starts_with("/usr/local/");
        };
        owned.has(path.as_bytes())
            || self
                .tree
                .real(path.as_bytes())
                .is_some_and(|real| owned.has(&real))
    }

    /// The text of the file at `path`, links followed; `None` if there is none. What cannot be read is noted.
    fn text(&self, path: &str, notes: &mut Notes) -> Option<String> {
        const MOST: u64 = 1024 * 1024;
        match self.tree.file(path.as_bytes(), MOST) {
            Ok(bytes) => Some(String::from_utf8_lossy(&bytes?).into_owned()),
            Err(error) => {
                notes.unknown(cannot_read(path, &error));
                None
            }
        }
    }

    /// The names in the folder at `path`, none if there is no such folder. What cannot be read is noted.
    fn names(&self, path: &str, notes: &mut Notes) -> Vec<String> {
        match self.tree.list(path) {
            Ok(names) => {
                let names = names.unwrap_or_default();
                // Those of the system have more.
                if names.len() > MAX_FILES && !path.starts_with("/usr/") {
                    notes.unknown(format!(
                        "{path}: it has {} files, and {MAX_FILES} were read",
                        names.len()
                    ));
                    return names
                        .into_iter()
                        .take(MAX_FILES)
                        .map(|name| String::from_utf8_lossy(&name).into_owned())
                        .collect();
                }
                let names = names.into_iter();
                names
                    .map(|name| String::from_utf8_lossy(&name).into_owned())
                    .collect()
            }
            Err(error) => {
                notes.unknown(cannot_read(path, &error));
                Vec::new()
            }
        }
    }
}

/// What is said once of all that only root can read.
const NOT_ROOT: &str = "what only root can read: run it as root";

fn cannot_read(path: &str, error: &std::io::Error) -> String {
    if error.kind() == std::io::ErrorKind::PermissionDenied && !tw_os::is_admin() {
        return NOT_ROOT.to_owned();
    }
    format!("{path}: {error}")
}

/// Looks for signs that someone is inside `machine`. With `is_live`, also at what runs, which only makes sense for this machine.
///
/// It reads every program of `/usr/bin`, which takes some seconds. `done` counts the packages compared so far.
#[must_use]
pub fn hunt(machine: &Machine, is_live: bool, done: &AtomicU64) -> Hunted {
    let mut notes = Notes::default();
    let tree = match Tree::open(machine.root()) {
        Ok(tree) => tree,
        Err(error) => {
            notes.unknown(cannot_read("/", &error));
            return notes.finish();
        }
    };
    let owned = match Owned::of(&tree) {
        Ok(owned) => Some(owned),
        Err(PackagesError::NoDatabase) => {
            notes.unknown("which files are from packages: only RPM and dpkg are known".to_owned());
            None
        }
        Err(error) => {
            notes.unknown(format!("which files are from packages: {error}"));
            None
        }
    };
    let place = Place {
        machine,
        tree: &tree,
        owned: owned.as_ref(),
        homes: tw_program::homes_of(machine.root()),
    };
    startup::look(&place, &mut notes);
    doors::look(&place, &mut notes);
    files::look(&place, is_live, done, &mut notes);
    if is_live {
        running::look(&place, &mut notes);
        kernel::look(&place, &mut notes);
    }
    notes.finish()
}

#[cfg(test)]
mod tests;
