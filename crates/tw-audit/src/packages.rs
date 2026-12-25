//! Installed files compared with what their packages say (TW-FIL-002, ADR 0021).
//!
//! `dpkg` and `rpm` read the databases of the package managers, which say what each file was when it was
//! installed. `compare` looks at what it is now. As with every check, nothing is run and nothing is
//! written.

mod compare;
mod dpkg;
mod owned;
mod rpm;
mod sqlite;

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError, mpsc};
use std::thread;

use serde::Serialize;
use tw_schema::RawText;

use crate::Machine;
use crate::tree::Tree;
use compare::Seen;
pub(crate) use owned::Owned;

/// Packages read and not compared yet: enough for no thread to wait.
const QUEUE: usize = 32;

/// Most threads that compare. More would only wait for the disk.
const MAX_THREADS: usize = 8;

/// A file as its package installed it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Expected {
    /// Its absolute path.
    path: Vec<u8>,
    content: Content,
    /// Its kind, as in `st_mode`.
    kind: u32,
    /// Its permissions, as in `st_mode`; `None` if the package manager does not keep them.
    permissions: Option<u32>,
    /// Whether it must belong to root.
    of_root: bool,
    /// Whether the package says that it may not be there.
    may_be_missing: bool,
    role: Role,
}

/// What a file held.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Content {
    Md5([u8; 16]),
    Sha256([u8; 32]),
    Sha512(Box<[u8; 64]>),
    /// The path a link leads to.
    Link(Vec<u8>),
    /// Nothing to compare with.
    Unknown,
}

/// What a file is for, which says what a difference means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    /// Made to be changed: a setting.
    Setting,
    /// Often left out on purpose, in containers above all.
    Documentation,
    Other,
}

/// A package, and the files it installed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Package {
    name: String,
    files: Vec<Expected>,
}

/// What is different about a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Change {
    /// It holds something else.
    Content,
    /// It is not of the same kind: a link in place of a file, for example.
    Kind,
    /// It runs with the rights of its owner or group, whoever starts it, and did not (setuid, setgid).
    Setuid,
    /// Everyone can write it, and could not.
    WritableByAll,
    /// It belonged to root, and belongs to another user.
    Owner,
}

/// A file that is not as its package installed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Difference {
    /// Its path. Escape it before printing.
    pub path: RawText,
    /// The package it is from. Escape it too.
    pub package: String,
    /// What is different; empty when the file is missing.
    pub changes: Vec<Change>,
}

/// What came out of the comparison.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Comparison {
    /// Packages compared.
    pub packages: u64,
    /// Packages that do not say what their files were.
    pub silent_packages: u64,
    /// Files looked at.
    pub files: u64,
    /// Files changed, by path, settings left out.
    pub changed: Vec<Difference>,
    /// Settings changed, which is what they are for, by path.
    pub settings: Vec<Difference>,
    /// Files missing, by path, documentation left out.
    pub missing: Vec<Difference>,
    /// Pieces of documentation missing.
    pub missing_documentation: u64,
    /// Files that could not be read, usually for lack of rights.
    pub unreadable: u64,
}

/// Why packages could not be compared.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PackagesError {
    /// This machine has no database of packages that is known here.
    #[error("no package database found: only those of RPM and dpkg are known")]
    NoDatabase,
    /// Files moved under the comparison: what it found would be false.
    #[error("packages were installed or removed in the meantime: run it again")]
    Moved,
    /// Something could not be read.
    #[error("cannot read {path}: {source}")]
    Read {
        /// What.
        path: String,
        /// Why.
        source: io::Error,
    },
}

impl PackagesError {
    fn read(path: &str, source: io::Error) -> Self {
        Self::Read {
            path: path.to_owned(),
            source,
        }
    }
}

/// Compares the files of every package of `machine` with what they were when they were installed. It
/// reads them all, which takes a minute or more on a full system. `done` counts the packages compared so far.
///
/// # Errors
///
/// Fails if there is no known database of packages, or if it cannot be read.
pub fn compare_packages(machine: &Machine, done: &AtomicU64) -> Result<Comparison, PackagesError> {
    compare_some(machine, done, |_| true)
}

/// The same for the files whose path `is_wanted` only.
pub(crate) fn compare_some(
    machine: &Machine,
    done: &AtomicU64,
    is_wanted: impl Fn(&[u8]) -> bool,
) -> Result<Comparison, PackagesError> {
    let tree = Tree::open(machine.root()).map_err(|error| PackagesError::read("/", error))?;
    let (has_dpkg, rpm) = (dpkg::is_there(&tree), rpm::place(&tree));
    if !has_dpkg && rpm.is_none() {
        return Err(PackagesError::NoDatabase);
    }
    let stamps = || {
        let rpm = rpm.map(|place| [tree.stamp(place), tree.stamp(&rpm::log(place))]);
        (tree.stamp(dpkg::STATUS), rpm)
    };
    let before = stamps();
    let threads = thread::available_parallelism().map_or(1, |n| n.get().min(MAX_THREADS));
    let (packages, queue) = mpsc::sync_channel::<Package>(QUEUE);
    let queue = Mutex::new(queue);
    let next = || {
        let queue = queue.lock().unwrap_or_else(PoisonError::into_inner);
        queue.recv().ok()
    };
    let (read, mut found) = thread::scope(|scope| {
        let compare = || {
            let mut found = Comparison::default();
            while let Some(package) = next() {
                found.add(&tree, &package, machine.root_uid());
                done.fetch_add(1, Ordering::Relaxed);
            }
            found
        };
        let workers: Vec<_> = (0..threads).map(|_| scope.spawn(compare)).collect();
        // A thread that is gone panicked, and is reported below.
        let mut each = |mut package: Package| {
            package.files.retain(|file| is_wanted(&file.path));
            drop(packages.send(package));
        };
        let mut read = || {
            if let Some(place) = rpm {
                rpm::packages(&tree, place, &mut each)?;
            }
            if has_dpkg {
                dpkg::packages(&tree, &mut each)
            } else {
                Ok(0)
            }
        };
        let read = read();
        drop(packages);
        let mut found = Comparison::default();
        for worker in workers {
            match worker.join() {
                Ok(part) => found.merge(part),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        (read, found)
    });
    found.silent_packages = read?;
    leave_out_choices(&tree, &mut found.changed);
    if stamps() != before {
        return Err(PackagesError::Moved);
    }
    for list in [&mut found.changed, &mut found.settings, &mut found.missing] {
        list.sort_by(|a, b| (&a.path, &a.package).cmp(&(&b.path, &b.package)));
    }
    Ok(found)
}

/// Leaves out the files that gave way to one of another package, as `alternatives` does: `/usr/bin/ld` leads to `/etc/alternatives/ld`, and
/// that one to `/usr/bin/ld.bfd`, which a package installed too, and which is compared for itself. Fedora 45 does it for `ld` on every machine.
fn leave_out_choices(tree: &Tree, changed: &mut Vec<Difference>) {
    let leads_to = |file: &Difference| {
        let path = file.path.as_bytes();
        (file.changes == [Change::Kind] && compare::is_a_choice(tree, path))
            .then(|| tree.real(path))
            .flatten()
    };
    if !changed.iter().any(|file| leads_to(file).is_some()) {
        return;
    }
    // Read again, which takes a second: only when there is one. Without it, they stay.
    let Ok(owned) = Owned::of(tree) else {
        return;
    };
    changed.retain(|file| !leads_to(file).is_some_and(|real| owned.has(&real)));
}

/// `N` bytes written in hexadecimal.
fn hexadecimal<const N: usize>(text: &[u8]) -> Option<[u8; N]> {
    if text.len() != 2 * N {
        return None;
    }
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let mut bytes = [0; N];
    for (byte, two) in bytes.iter_mut().zip(text.chunks_exact(2)) {
        *byte = u8::try_from(digit(two[0])? * 16 + digit(two[1])?).ok()?;
    }
    Some(bytes)
}

impl Comparison {
    fn add(&mut self, tree: &Tree, package: &Package, root_uid: u32) {
        self.packages += 1;
        for file in &package.files {
            self.files += 1;
            let seen = compare::look(tree, file, root_uid);
            let list = match (&seen, file.role) {
                (Seen::Same, _) => continue,
                (Seen::Unreadable, _) => {
                    self.unreadable += 1;
                    continue;
                }
                (Seen::Missing, _) if file.may_be_missing => continue,
                (Seen::Missing, Role::Documentation) => {
                    self.missing_documentation += 1;
                    continue;
                }
                (Seen::Missing, _) => &mut self.missing,
                (Seen::Changed(changes), Role::Setting) if changes[..] == [Change::Content] => {
                    &mut self.settings
                }
                (Seen::Changed(_), _) => &mut self.changed,
            };
            let (path, _) = RawText::truncating_to(file.path.clone(), RawText::MAX_LEN);
            list.push(Difference {
                path,
                package: package.name.clone(),
                changes: match seen {
                    Seen::Changed(changes) => changes,
                    _ => Vec::new(),
                },
            });
        }
    }

    fn merge(&mut self, other: Self) {
        self.packages += other.packages;
        self.files += other.files;
        self.changed.extend(other.changed);
        self.settings.extend(other.settings);
        self.missing.extend(other.missing);
        self.missing_documentation += other.missing_documentation;
        self.unreadable += other.unreadable;
    }
}

#[cfg(test)]
mod tests;
