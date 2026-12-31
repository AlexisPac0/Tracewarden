//! Which packages of npm and of Python are on this machine, for whoever compares them with a list (TW-SUP-001, ADR 0065).
//!
//! Only names and versions are read, where each tool writes them: `package.json` in `node_modules`, and the name of the folder that ends with `.dist-info` for Python.
//! Nothing is run, no link is followed, and nothing is written.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[cfg(test)]
mod tests;

/// Deepest folder that is looked at, from where it starts.
const DEEPEST: usize = 14;

/// Most folders, and most packages.
const MOST_FOLDERS: u64 = 400_000;
const MOST_PACKAGES: usize = 200_000;

/// Largest `package.json` read. A few put their whole documentation in it.
const MOST_BYTES: u64 = 1024 * 1024;

/// Folders with thousands of files, and no package that someone installed.
const LEFT_OUT: &[&str] = &[
    ".git",
    "_cacache",
    "__pycache__",
    "target",
    "Steam",
    "steamapps",
    "Trash",
    "Temp",
    "Packages",
    "WinSxS",
];

/// Where packages come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Registry {
    /// The one of npm, for JavaScript.
    Npm,
    /// The Python Package Index.
    Pypi,
}

/// A package that is installed. All of it comes from files that someone else may have written: escape it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Installed {
    /// Where it comes from.
    pub registry: Registry,
    /// Its name; for Python, as [`plain`] writes it.
    pub name: String,
    /// Its version.
    pub version: String,
    /// The folder that has it.
    pub folder: String,
}

/// What was found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Packages {
    /// Each package, once for each folder that has it.
    pub found: Vec<Installed>,
    /// There were too many folders, and some were not looked at.
    pub is_cut: bool,
}

/// The name of a package of Python, in the one way that all of its names stand for.
#[must_use]
pub fn plain(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        let c = if matches!(c, '-' | '_' | '.') {
            '-'
        } else {
            c.to_ascii_lowercase()
        };
        if c != '-' || !out.ends_with('-') {
            out.push(c);
        }
    }
    out
}

/// The folders where packages are put for everyone.
#[must_use]
pub fn of_everyone() -> Vec<PathBuf> {
    let folders: &[&str] = if cfg!(windows) {
        &[
            r"C:\Program Files\nodejs\node_modules",
            r"C:\ProgramData\npm",
        ]
    } else {
        &[
            "/usr/local/lib",
            "/usr/local/lib64",
            "/usr/lib/node_modules",
            "/opt",
        ]
    };
    folders.iter().map(PathBuf::from).collect()
}

/// Looks for packages in `folders`, and in all that is in them.
#[must_use]
pub fn installed(folders: &[PathBuf]) -> Packages {
    let mut all = Packages::default();
    let mut left: Vec<(PathBuf, usize)> =
        folders.iter().map(|folder| (folder.clone(), 0)).collect();
    let mut seen = 0_u64;
    let mut known: BTreeSet<PathBuf> = BTreeSet::new();
    while let Some((folder, depth)) = left.pop() {
        if seen >= MOST_FOLDERS || all.found.len() >= MOST_PACKAGES {
            all.is_cut = true;
            break;
        }
        seen += 1;
        // One can be inside of another that was asked for.
        if depth == 0 && !known.insert(folder.clone()) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            // A link is no folder: what it leads to is found where it is.
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if let Some(package) = of_python(name) {
                all.found.push(Installed {
                    folder: folder.to_string_lossy().into_owned(),
                    ..package
                });
                continue;
            }
            if is_of_npm(&folder, name) {
                all.found.extend(of_npm(&path));
            }
            if depth < DEEPEST && !LEFT_OUT.contains(&name) {
                left.push((path, depth + 1));
            }
        }
    }
    all.found.sort_unstable();
    all.found.dedup();
    all
}

/// Whether `name`, in `folder`, is a package: right in `node_modules`, or under a scope such as `@types`.
fn is_of_npm(folder: &Path, name: &str) -> bool {
    let is_modules = |folder: Option<&Path>| {
        folder.is_some_and(|folder| {
            folder
                .file_name()
                .is_some_and(|name| name == "node_modules")
        })
    };
    let is_scope = || {
        let scope = folder.file_name().and_then(|name| name.to_str());
        scope.is_some_and(|scope| scope.starts_with('@')) && is_modules(folder.parent())
    };
    !name.starts_with(['.', '@']) && (is_modules(Some(folder)) || is_scope())
}

/// The package that is in `folder`, as its `package.json` says.
fn of_npm(folder: &Path) -> Option<Installed> {
    #[derive(Deserialize)]
    struct Said {
        name: Option<String>,
        version: Option<String>,
    }
    let path = folder.join("package.json");
    // Not through a link, nor a device that never ends.
    if !fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file()) {
        return None;
    }
    let mut bytes = Vec::new();
    let file = fs::File::open(&path).ok()?;
    file.take(MOST_BYTES).read_to_end(&mut bytes).ok()?;
    let said: Said = serde_json::from_slice(&bytes).ok()?;
    Some(Installed {
        registry: Registry::Npm,
        name: said.name?,
        version: said.version.unwrap_or_default(),
        folder: folder.to_string_lossy().into_owned(),
    })
}

/// The package of Python whose folder is called `name`: `requests-2.32.5.dist-info`.
fn of_python(name: &str) -> Option<Installed> {
    let rest = name
        .strip_suffix(".dist-info")
        .or_else(|| name.strip_suffix(".egg-info"))?;
    let (name, version) = rest.split_once('-')?;
    // An old one adds for which Python it is.
    let version = version.split("-py").next().unwrap_or(version);
    (!name.is_empty() && !version.is_empty()).then(|| Installed {
        registry: Registry::Pypi,
        name: plain(name),
        version: version.to_owned(),
        folder: String::new(),
    })
}
