//! The public list of malicious packages, which `.github/workflows/lists.yml` makes each day from <https://osv.dev> (ADR 0065).

use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash as _, Hasher as _};

use tw_schema::Timestamp;

use super::Registry;

/// What its first line starts with, and what its last one is.
const FORMAT: &str = "tw.packages/1 ";
const END: &str = "end";

/// Largest list. It has 6 MB in December 2026.
pub const MOST_BYTES: u64 = 64 * 1024 * 1024;

/// Fewest names of a list that makes sense: one that was emptied says that all is well.
pub(super) const FEWEST: usize = 1000;

/// The list of the malicious packages.
#[derive(Debug)]
pub struct List {
    text: String,
    made: Timestamp,
    names: usize,
}

impl List {
    /// Understands `text`.
    ///
    /// # Errors
    ///
    /// Says why it is no list, or not a whole one.
    pub fn new(text: String) -> Result<Self, String> {
        let first = text.lines().next().unwrap_or_default();
        let made = first
            .strip_prefix(FORMAT)
            .and_then(|made| serde_json::from_value(made.trim().into()).ok())
            .ok_or("it is not a list of packages")?;
        if text.lines().next_back() != Some(END) {
            return Err("its end is missing".to_owned());
        }
        // The first line, the last one, and the name of each registry.
        let names = text.lines().count().saturating_sub(4);
        if names < FEWEST {
            return Err(format!("it only has {names} names"));
        }
        Ok(Self { text, made, names })
    }

    /// When it was made.
    #[must_use]
    pub fn made(&self) -> Timestamp {
        self.made
    }

    /// How many names it has.
    #[must_use]
    pub fn names(&self) -> usize {
        self.names
    }

    /// The names of `registry`, each alone or followed by a space and a version.
    #[must_use]
    pub fn of(&self, registry: Registry) -> HashSet<&str> {
        self.lines(registry).collect()
    }

    fn lines(&self, registry: Registry) -> impl Iterator<Item = &str> {
        let name = match registry {
            Registry::Npm => "npm:",
            Registry::Pypi => "pypi:",
        };
        let lines = self
            .text
            .lines()
            .skip_while(move |line| *line != name)
            .skip(1);
        lines.take_while(|line| !line.ends_with(':') && *line != END)
    }
}

/// The same list, for whoever only asks whether a package is on it: a number for each name, eight bytes instead of thirty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Known(Vec<u64>);

impl Known {
    /// What `list` has.
    #[must_use]
    pub fn new(list: &List) -> Self {
        let of = |registry| list.lines(registry).map(move |line| number(registry, line));
        let mut all: Vec<u64> = of(Registry::Npm).chain(of(Registry::Pypi)).collect();
        all.sort_unstable();
        all.dedup();
        Self(all)
    }

    /// Whether this version of the package `name` is on the list, or the whole package. The name of one of Python is as [`super::plain`] writes it.
    #[must_use]
    pub fn has(&self, registry: Registry, name: &str, version: &str) -> bool {
        let is_there = |line: &str| self.0.binary_search(&number(registry, line)).is_ok();
        is_there(name) || is_there(&format!("{name} {version}"))
    }

    /// Whether it has nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The number that stands for a line. Two of them are the same by chance once in ten thousand years of installations.
fn number(registry: Registry, line: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    (registry, line).hash(&mut hasher);
    hasher.finish()
}
