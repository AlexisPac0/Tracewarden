//! Which files the packages of the machine installed, by path.

use std::collections::HashSet;

use super::{PackagesError, dpkg, rpm};
use crate::tree::Tree;

/// Folders that are a link to another on most systems, while packages still use both names.
const OLD_NAMES: [&str; 8] = [
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/usr/sbin",
    "/usr/lib64",
    "/var/run",
    "/usr/local/sbin",
];

/// The files that packages installed.
#[derive(Debug)]
pub(crate) struct Owned {
    files: HashSet<Vec<u8>>,
    /// The name of a folder that is a link, and where it leads.
    links: Vec<(&'static str, Vec<u8>)>,
}

impl Owned {
    /// Reads what every package of the machine installed. It takes about a second.
    pub(crate) fn of(tree: &Tree) -> Result<Self, PackagesError> {
        let (has_dpkg, rpm) = (dpkg::is_there(tree), rpm::place(tree));
        if !has_dpkg && rpm.is_none() {
            return Err(PackagesError::NoDatabase);
        }
        let real = |name: &&'static str| {
            let real = tree.real(name.as_bytes())?;
            (real != name.as_bytes()).then_some((*name, real))
        };
        let mut owned = Self {
            files: HashSet::new(),
            links: OLD_NAMES.iter().filter_map(real).collect(),
        };
        let mut paths = Vec::new();
        if let Some(place) = rpm {
            rpm::paths(tree, place, |path| paths.push(path))?;
        }
        if has_dpkg {
            dpkg::paths(tree, |path| paths.push(path))?;
        }
        owned.files = paths.into_iter().map(|path| owned.real(path)).collect();
        Ok(owned)
    }

    /// Whether a package installed the file at `path`.
    pub(crate) fn has(&self, path: &[u8]) -> bool {
        self.files.contains(&self.real(path.to_vec()))
    }

    /// The same path by the name that its folder really has.
    fn real(&self, path: Vec<u8>) -> Vec<u8> {
        let link = self.links.iter().find_map(|(name, real)| {
            let rest = path.strip_prefix(name.as_bytes())?;
            rest.starts_with(b"/").then(|| [real, rest].concat())
        });
        link.unwrap_or(path)
    }
}
