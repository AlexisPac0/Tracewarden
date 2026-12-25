//! The packages of Debian and Ubuntu, in `/var/lib/dpkg/info`.
//!
//! `<package>.md5sums` gives the sum of each file, but for settings. It is part of the package, and never changed
//! after: a file that another package replaced since is still in it, but not in `<package>.list` any more.

use std::collections::{HashMap, HashSet};

use super::compare::FILE;
use super::{Content, Expected, Package, PackagesError, Role};
use crate::tree::Tree;

const INFO: &str = "/var/lib/dpkg/info";

/// Written again each time a package comes or goes.
pub(super) const STATUS: &str = "/var/lib/dpkg/status";

/// Files of packages that were given another name, so that a file of another package or of the owner can take
/// their place: three lines for each, the path, the new one, and who asked.
const DIVERSIONS: &str = "/var/lib/dpkg/diversions";

/// Folders of documentation, which containers often leave out.
const DOCUMENTATION: [&[u8]; 5] = [
    b"/usr/share/doc/",
    b"/usr/share/man/",
    b"/usr/share/info/",
    b"/usr/share/locale/",
    b"/usr/share/lintian/",
];

/// Whether the machine has packages of this kind.
pub(super) fn is_there(tree: &Tree) -> bool {
    matches!(tree.list(INFO), Ok(Some(names)) if !names.is_empty())
}

/// Gives each package to `each`, and returns how many say nothing of their files.
pub(super) fn packages(tree: &Tree, mut each: impl FnMut(Package)) -> Result<u64, PackagesError> {
    let read = |path: &str| {
        let bytes = tree.read(path);
        bytes.map_err(|error| PackagesError::read(path, error))
    };
    let names = tree.list(INFO);
    let names = names.map_err(|error| PackagesError::read(INFO, error))?;
    let diverted = diversions(&read(DIVERSIONS)?.unwrap_or_default());
    let mut silent = 0;
    for name in names.unwrap_or_default() {
        let name = String::from_utf8_lossy(&name).into_owned();
        let Some(name) = name.strip_suffix(".list") else {
            continue;
        };
        let part = |kind: &str| read(&format!("{INFO}/{name}.{kind}"));
        let installed = part("list")?.unwrap_or_default();
        let Some(sums) = part("md5sums")? else {
            silent += 1;
            continue;
        };
        let settings = part("conffiles")?.unwrap_or_default();
        each(Package {
            name: name.to_owned(),
            files: files(name, &sums, &installed, &settings, &diverted),
        });
    }
    Ok(silent)
}

/// Gives the path of each file of each package to `each`, wherever it was put.
pub(super) fn paths(tree: &Tree, mut each: impl FnMut(Vec<u8>)) -> Result<(), PackagesError> {
    let read = |path: &str| {
        let bytes = tree.read(path);
        bytes.map_err(|error| PackagesError::read(path, error))
    };
    let names = tree.list(INFO);
    let names = names.map_err(|error| PackagesError::read(INFO, error))?;
    for diversion in diversions(&read(DIVERSIONS)?.unwrap_or_default()).into_values() {
        each(diversion.to);
    }
    for name in names.unwrap_or_default() {
        if name.ends_with(b".list") {
            let list = read(&format!("{INFO}/{}", String::from_utf8_lossy(&name)))?;
            lines(&list.unwrap_or_default()).for_each(|path| each(path.to_vec()));
        }
    }
    Ok(())
}

/// The files of the package `name`.
fn files(
    name: &str,
    sums: &[u8],
    installed: &[u8],
    settings: &[u8],
    diverted: &HashMap<Vec<u8>, Diversion>,
) -> Vec<Expected> {
    let installed: HashSet<&[u8]> = lines(installed).collect();
    let settings: HashSet<&[u8]> = lines(settings).collect();
    // `libc6:amd64` is `libc6` in the diversions.
    let name = name.split(':').next().unwrap_or(name);
    lines(sums)
        .filter_map(|line| {
            let (sum, path) = line.split_at_checked(32)?;
            let path = [b"/", path.trim_ascii_start()].concat();
            if !installed.contains(&path[..]) {
                return None;
            }
            let role = if settings.contains(&path[..]) {
                Role::Setting
            } else if DOCUMENTATION.iter().any(|folder| path.starts_with(folder)) {
                Role::Documentation
            } else {
                Role::Other
            };
            let elsewhere = diverted.get(&path).filter(|by| by.package != name);
            Some(Expected {
                content: Content::Md5(super::hexadecimal(sum)?),
                path: elsewhere.map_or(path, |by| by.to.clone()),
                // Links are not in the list.
                kind: FILE,
                permissions: None,
                of_root: false,
                may_be_missing: false,
                role,
            })
        })
        .collect()
}

struct Diversion {
    to: Vec<u8>,
    /// Who asked for it, and keeps the path: `:` for the owner of the machine.
    package: String,
}

fn diversions(text: &[u8]) -> HashMap<Vec<u8>, Diversion> {
    let lines: Vec<&[u8]> = lines(text).collect();
    lines
        .chunks_exact(3)
        .map(|three| {
            let diversion = Diversion {
                to: three[1].to_vec(),
                package: String::from_utf8_lossy(three[2]).into_owned(),
            };
            (three[0].to_vec(), diversion)
        })
        .collect()
}

fn lines(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    text.split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
}
