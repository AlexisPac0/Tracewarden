//! What an intruder leaves on Linux (ADR 0041).

mod doors;
mod files;
mod kernel;
mod running;
mod startup;

use std::sync::atomic::AtomicU64;

use tw_os::extensions::OF_LINUX;

use super::{
    At, Begin, Beginnings, Hunted, Key, Kind, Notes, Start, detour, extensions, key_shown, shell,
    shortened,
};
use crate::machine::Machine;
use crate::packages::{Owned, PackagesError};
use crate::tree::Tree;

/// Most files looked at in a folder. Anyone can fill one of their own.
const MAX_FILES: usize = 2000;

/// What is looked at.
struct Place<'a> {
    machine: &'a Machine,
    tree: &'a Tree,
    /// Which files packages installed; `None` if nothing on this machine says it.
    owned: Option<&'a Owned>,
    homes: Vec<String>,
}

impl<'a> Place<'a> {
    fn new(machine: &'a Machine, tree: &'a Tree, owned: Option<&'a Owned>) -> Self {
        Self {
            machine,
            tree,
            owned,
            homes: tw_program::homes_of(machine.root()),
        }
    }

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
    let Some(tree) = open(machine, &mut notes) else {
        return notes.finish();
    };
    let owned = owned(&tree, &mut notes);
    let place = Place::new(machine, &tree, owned.as_ref());
    startup::look(&place, &mut notes);
    doors::look(&place, &mut notes);
    browsers(&place, &mut notes);
    files::look(&place, is_live, done, &mut notes);
    if is_live {
        detour::look(machine.root(), &mut notes);
        running::look(&place, &mut notes);
        kernel::look(&place, &mut notes);
    }
    notes.finish()
}

/// What starts by itself on `machine`, and that no package installed (ADR 0063). It runs nothing, as [`hunt`].
#[must_use]
pub fn begins(machine: &Machine) -> Beginnings {
    let mut notes = Notes::default();
    if let Some(tree) = open(machine, &mut notes) {
        let owned = owned(&tree, &mut notes);
        startup::look(&Place::new(machine, &tree, owned.as_ref()), &mut notes);
    }
    Beginnings {
        found: notes.begins,
        unknown: notes.done.unknown,
    }
}

fn open(machine: &Machine, notes: &mut Notes) -> Option<Tree> {
    Tree::open(machine.root())
        .map_err(|error| notes.unknown(cannot_read("/", &error)))
        .ok()
}

/// Which files packages installed.
fn owned(tree: &Tree, notes: &mut Notes) -> Option<Owned> {
    match Owned::of(tree) {
        Ok(owned) => Some(owned),
        Err(PackagesError::NoDatabase) => {
            notes.unknown("which files are from packages: only RPM and dpkg are known".to_owned());
            None
        }
        Err(error) => {
            notes.unknown(format!("which files are from packages: {error}"));
            None
        }
    }
}

/// The extensions of the browsers of each person.
fn browsers(place: &Place<'_>, notes: &mut Notes) {
    for home in &place.homes {
        for browser in OF_LINUX {
            let profiles = format!("{home}/{}", browser.profiles);
            for profile in place.names(&profiles, notes) {
                for file in browser.family.files() {
                    let path = format!("{profiles}/{profile}/{file}");
                    match place.tree.file(path.as_bytes(), extensions::MOST) {
                        Ok(Some(text)) => extensions::look(&path, &text, notes),
                        Ok(None) => {}
                        Err(error) => notes.unknown(cannot_read(&path, &error)),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
