//! Packages of npm and of Python: how one is known when it arrives, what it runs then and whether it hides it (TW-SUP-004, ADR 0070), and the public list of those that are
//! malicious (TW-SUP-001, ADR 0065).
//!
//! Pure: it reads texts that someone gives it, and runs nothing.

mod list;

use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::Value;
use tw_schema::Trap;

use crate::skills::{self, Found, Piece};

pub use list::{Known, List, MOST_BYTES};

/// The file of npm that says what a package is.
pub const MANIFEST: &str = "package.json";

/// The one that has npm compile something, which can run commands too.
pub const BUILD: &str = "binding.gyp";

/// The one of Python, in a folder that has the name and the version.
const METADATA: &str = "METADATA";

/// Names of variables that a program which scrambles others gives: `_0x3f2a1b`. Fewest different ones in a script that was scrambled.
const SCRAMBLED: usize = 12;

/// Where packages come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Registry {
    /// The one of npm, for JavaScript.
    Npm,
    /// The Python Package Index.
    Pypi,
}

/// The folders of a home where packages are put for its owner, on Windows, where they are apart from the rest. Most are not there.
pub fn places(home: &Path) -> impl Iterator<Item = PathBuf> {
    [
        r"AppData\Roaming\npm",
        r"AppData\Roaming\Python",
        r"AppData\Local\Programs\Python",
    ]
    .iter()
    .map(|place| home.join(place))
}

/// What a file that was just written says of a package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arrival {
    /// A package of npm with this name: what it holds says the version.
    Npm(String),
    /// A package of Python: its name, as [`plain`] writes it, and its version.
    Python(String, String),
    /// A file whose lines Python runs each time that it starts, with its name.
    Startup(String),
}

impl Arrival {
    /// What the file at `path` says, by its name.
    #[must_use]
    pub fn of(path: &str) -> Option<Self> {
        let path = path.replace('\\', "/");
        let mut parts = path.rsplit('/');
        let (file, folder) = (parts.next()?, parts.next()?);
        let (above, higher) = (
            parts.next().unwrap_or_default(),
            parts.next().unwrap_or_default(),
        );
        if file == MANIFEST {
            if folder.starts_with(['.', '@']) {
                return None;
            }
            if above == "node_modules" {
                return Some(Self::Npm(folder.to_owned()));
            }
            let is_scoped = above.starts_with('@');
            if is_scoped && higher == "node_modules" {
                return Some(Self::Npm(format!("{above}/{folder}")));
            }
            // Bun keeps them so, and makes links: `chalk@5.6.1@@@1`.
            let (name, _) = folder.split_once('@')?;
            return path.contains("/.bun/install/cache/").then(|| {
                Self::Npm(if is_scoped {
                    format!("{above}/{name}")
                } else {
                    name.to_owned()
                })
            });
        }
        if file == METADATA {
            return of_python(folder).map(|(name, version)| Self::Python(name, version));
        }
        let startup = file.strip_suffix(".pth")?;
        matches!(folder, "site-packages" | "dist-packages")
            .then(|| Self::Startup(startup.to_owned()))
    }
}

/// The package of Python whose folder is called `name`, `requests-2.32.5.dist-info`: its name, as [`plain`] writes it, and its version.
#[must_use]
pub fn of_python(name: &str) -> Option<(String, String)> {
    let rest = name
        .strip_suffix(".dist-info")
        .or_else(|| name.strip_suffix(".egg-info"))?;
    let (name, version) = rest.split_once('-')?;
    // An old one adds for which Python it is.
    let version = version.split("-py").next().unwrap_or(version);
    (!name.is_empty() && !version.is_empty()).then(|| (plain(name), version.to_owned()))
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

/// What `package.json` says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Manifest {
    /// The name.
    pub name: String,
    /// The version.
    pub version: String,
    /// What npm runs when it installs it, in this order.
    pub commands: Vec<String>,
}

impl Manifest {
    /// Reads it; `None` if it is not one.
    #[must_use]
    pub fn new(text: &[u8]) -> Option<Self> {
        // Some editors leave a mark at the start.
        let text = text.strip_prefix(b"\xef\xbb\xbf").unwrap_or(text);
        let said: Value = serde_json::from_slice(text).ok()?;
        fn word(value: Option<&Value>) -> &str {
            value.and_then(Value::as_str).unwrap_or_default()
        }
        let scripts = said.get("scripts");
        let commands = ["preinstall", "install", "postinstall"]
            .iter()
            .map(|when| word(scripts.and_then(|scripts| scripts.get(when))).to_owned())
            .filter(|command| !command.trim().is_empty());
        Some(Self {
            name: word(said.get("name")).to_owned(),
            version: word(said.get("version")).to_owned(),
            commands: commands.collect(),
        })
    }
}

/// Whether the text of a `package.json` can hold a command that runs at the installation. Asked before it is read.
#[must_use]
pub fn may_run(text: &[u8]) -> bool {
    text.windows(8).any(|word| word == b"install\"")
}

/// Whether `text` names the file `name` of the same package, with or without what its name ends with.
#[must_use]
pub fn names(text: &[u8], name: &str) -> bool {
    let (stem, _) = name.rsplit_once('.').unwrap_or((name, ""));
    // `scripts/index.js` is asked for as `scripts`.
    let stem = stem.strip_suffix("/index").unwrap_or(stem);
    !stem.is_empty() && text.windows(stem.len()).any(|word| word == stem.as_bytes())
}

/// The commands that compiling runs: what is between `<!(` and `)` in `binding.gyp`.
fn of_the_build(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("<!") {
        rest = &rest[at + 2..];
        let inside = rest.strip_prefix('@').unwrap_or(rest);
        if let Some(inside) = inside.strip_prefix('(') {
            let end = inside.find(['\n', '\r']).unwrap_or(inside.len());
            found.push(inside[..end].to_owned());
        }
    }
    found
}

/// What a package hides of what it runs when it is installed. `pieces` are the files that it names, `package.json` among them.
#[must_use]
pub fn trap(manifest: &Manifest, pieces: &[Piece]) -> Option<Found> {
    let build = pieces.iter().find(|piece| piece.name == BUILD);
    let of_build = build.map(|piece| of_the_build(&String::from_utf8_lossy(&piece.start)));
    let in_build = of_build.unwrap_or_default();
    let commands = manifest.commands.iter().map(|command| (MANIFEST, command));
    let commands: Vec<(&str, &String)> = commands
        .chain(in_build.iter().map(|command| (BUILD, command)))
        .collect();
    let runs = |name: &str| {
        commands
            .iter()
            .any(|(_, command)| names(command.as_bytes(), name))
    };
    let mut found = Vec::new();
    for piece in pieces.iter().filter(|piece| runs(&piece.name)) {
        let text = String::from_utf8_lossy(&piece.start);
        let hides = skills::hides(&piece.name, &text);
        found.extend(hides.map(|text| Found::new(Trap::HiddenCode, &piece.name, text)));
    }
    for (file, command) in commands {
        // `node -e "…"`: it can be all there.
        let hides = skills::hides("command.js", command);
        found.extend(hides.map(|text| Found::new(Trap::HiddenCode, file, text)));
        if skills::is_fetched_and_run(command) {
            found.push(Found::new(Trap::FetchedAndRun, file, command));
        }
    }
    found.sort_by_key(|found| found.trap);
    found.into_iter().next()
}

/// Whether a script was scrambled so that nobody can read it: its variables have names such as `_0x3f2a1b`.
#[must_use]
pub fn is_scrambled(text: &str) -> bool {
    let mut seen = std::collections::HashSet::new();
    for (at, _) in text.match_indices("_0x") {
        let rest = &text.as_bytes()[at + 3..];
        let length = rest
            .iter()
            .take_while(|byte| byte.is_ascii_hexdigit())
            .count();
        if (4..=6).contains(&length) {
            seen.insert(&rest[..length]);
            if seen.len() >= SCRAMBLED {
                return true;
            }
        }
    }
    false
}

/// The line of a `.pth` file that has Python run something hidden each time that it starts. Honest ones set a path, or load a part of `setuptools`.
#[must_use]
pub fn hidden_at_startup(text: &str) -> Option<&str> {
    const RUNS: &[&str] = &[
        "exec(",
        "eval(",
        "compile(",
        "__import__(",
        "subprocess",
        "os.system",
        "popen(",
    ];
    const HIDES: &[&str] = &[
        "b64decode",
        "b85decode",
        "a85decode",
        "fromhex",
        "zlib",
        "marshal",
        "urlopen",
        "requests.",
        "http",
        "socket",
        "chr(",
        "subprocess",
        "os.system",
        "popen(",
    ];
    text.lines().find(|line| {
        // Python runs the lines that start so, and no other.
        let is_run = line.starts_with("import ") || line.starts_with("import\t");
        let holds = |words: &[&str]| words.iter().any(|word| line.contains(word));
        is_run && holds(RUNS) && holds(HIDES)
    })
}

#[cfg(test)]
mod tests;
