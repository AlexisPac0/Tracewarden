//! `cargo xtask test-rules`: checks every rule of a tree against its test events, its learning
//! sheet and the feature catalogue (ADR 0012).
//!
//! Each rule `rules/<domain>/<ID>.toml` has a folder `rules/<domain>/<ID>.tests` with at least
//! one `positive-*.jsonl` file, on which the rule must fire at least once, and one
//! `negative-*.jsonl` file, on which it must never fire. Test files hold one event, of `tw.event/2` to `tw.event/6`,
//! per line, decoded strictly, fed in order to a fresh rule state per file, so a file can hold a
//! burst for a count rule. Every problem is reported, each on its own line.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, FileType};
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use tw_engine::{LoadedRule, Rule, Signal, Together, TreeKind, load_tree};
use tw_schema::escape::escaped;
use tw_schema::{Event, SCHEMA_VERSION};

/// Largest test file, in bytes.
pub const MAX_TEST_FILE_BYTES: u64 = 1024 * 1024;

/// Most events in one test file. Lines are counted before any is decoded.
pub const MAX_TEST_EVENTS: usize = 10_000;

/// Largest learning sheet or catalogue read, in bytes.
const MAX_DOC_BYTES: u64 = 1024 * 1024;

/// The sections every learning sheet has, as listed in `learn/README.md`.
pub const LEARN_HEADINGS: [&str; 5] = [
    "## What happened",
    "## How the attack works",
    "## How to defend",
    "## Try it in a lab",
    "## Go further",
];

/// Where the checked files are.
#[derive(Debug, Clone, Copy)]
pub struct Tree<'a> {
    /// The rules tree, `rules/`.
    pub rules: &'a Path,
    /// The learning sheets, `learn/`.
    pub learn: &'a Path,
    /// The feature catalogue, `docs/FEATURES.md`.
    pub features: &'a Path,
    /// Whether the tree may hold fixture IDs (900 to 999).
    pub kind: TreeKind,
}

/// What the check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// How many rules were loaded.
    pub rules: usize,
    /// Every problem, one line each; empty when the tree passes.
    pub failures: Vec<String>,
}

impl Report {
    /// Whether the tree passed.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.failures.is_empty()
    }

    /// The last line to print: `3 rules checked`, or how many problems were found.
    #[must_use]
    pub fn summary(&self) -> String {
        if self.passed() {
            format!("{} checked", plural(self.rules, "rule"))
        } else {
            format!(
                "test-rules failed: {}",
                plural(self.failures.len(), "problem")
            )
        }
    }
}

/// Checks every rule of `tree`. When a rule file cannot be loaded, only the loading errors are
/// reported, all of them.
#[must_use]
pub fn check(tree: &Tree<'_>) -> Report {
    let rules = match load_tree(tree.rules, tree.kind) {
        Ok(rules) => rules,
        Err(errors) => {
            return Report {
                rules: 0,
                failures: errors.iter().map(ToString::to_string).collect(),
            };
        }
    };
    let mut failures = Vec::new();
    for loaded in &rules {
        check_tests(loaded, &rules, &mut failures);
    }
    check_orphans(tree.rules, &rules, &mut failures);
    check_learn(tree.learn, &rules, &mut failures);
    check_features(tree.features, &rules, &mut failures);
    Report {
        rules: rules.len(),
        failures,
    }
}

/// Checks the test folder of one rule and runs the rule on each of its files, with those of `all` that it follows.
fn check_tests(loaded: &LoadedRule, all: &[LoadedRule], failures: &mut Vec<String>) {
    let id = loaded.rule.id();
    let folder = loaded.file.with_extension("tests");
    // The loader already refused a link or a file in place of the folder.
    if fs::symlink_metadata(&folder).is_err() {
        failures.push(format!(
            "{}: {id} has no test folder {}: add positive-*.jsonl and negative-*.jsonl there",
            show(&loaded.file),
            show(&folder)
        ));
        return;
    }
    let entries = match entries(&folder) {
        Ok(entries) => entries,
        Err(problem) => {
            failures.push(problem);
            return;
        }
    };
    let (mut positives, mut negatives) = (0, 0);
    for (path, file_type) in entries {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if file_type.is_file() && is_test_file(name, "positive-") {
            positives += 1;
            check_file(&loaded.rule, all, &path, true, failures);
        } else if file_type.is_file() && is_test_file(name, "negative-") {
            negatives += 1;
            check_file(&loaded.rule, all, &path, false, failures);
        } else {
            failures.push(format!(
                "{}: unexpected entry: test files are regular files named positive-*.jsonl or \
                 negative-*.jsonl",
                show(&path)
            ));
        }
    }
    if positives == 0 {
        failures.push(format!(
            "{}: {id} has no positive-*.jsonl file: add events it must fire on",
            show(&folder)
        ));
    }
    if negatives == 0 {
        failures.push(format!(
            "{}: {id} has no negative-*.jsonl file: add events it must never fire on",
            show(&folder)
        ));
    }
}

/// Whether `name` matches `<kind>*.jsonl`.
fn is_test_file(name: &str, kind: &str) -> bool {
    name.strip_prefix(kind)
        .is_some_and(|rest| rest.ends_with(".jsonl"))
}

/// Runs `rule`, with those of `all` that it follows, on the events of one test file: a positive file must make it fire at least
/// once, a negative file never.
fn check_file(
    rule: &Rule,
    all: &[LoadedRule],
    path: &Path,
    positive: bool,
    failures: &mut Vec<String>,
) {
    let events = match read_events(path) {
        Ok(events) => events,
        Err(problem) => {
            failures.push(problem);
            return;
        }
    };
    let id = rule.id();
    // A fresh state for each file, fed in file order. The clock is the newest event time so
    // far, as a real clock never runs behind the events it already took: an event that comes
    // late is judged as it would be live, and the clock never seems to step back.
    let mut state = Together::new(rule, all.iter().map(|other| &other.rule));
    let mut clock = None;
    let fired: Vec<usize> = (1..)
        .zip(&events)
        .filter(|(_, event)| {
            let now = *clock.insert(clock.map_or(event.time, |time| event.time.max(time)));
            let signals = state.observe(event, now);
            signals
                .iter()
                .any(|signal| matches!(signal, Signal::Fired(_)))
        })
        .map(|(line, _)| line)
        .collect();
    match (positive, fired.first()) {
        (true, None) => failures.push(format!(
            "{}: {id} never fired on {}: a positive file must make it fire at least once",
            show(path),
            plural(events.len(), "event")
        )),
        (false, Some(line)) => failures.push(format!(
            "{}:{line}: {id} fired on this event ({} of {} in the file): a negative file must \
             never make it fire",
            show(path),
            fired.len(),
            events.len()
        )),
        _ => {}
    }
}

/// The versions of the events of a test file. Each is the one before with more in it, so what was written before still holds.
const TEST_SCHEMAS: [&str; 5] = [
    "tw.event/2",
    "tw.event/3",
    "tw.event/4",
    "tw.event/5",
    SCHEMA_VERSION,
];

/// Only the version of an event, read before the event itself.
#[derive(Deserialize)]
struct Version {
    schema: String,
}

/// The events of a test file: at most [`MAX_TEST_FILE_BYTES`] and [`MAX_TEST_EVENTS`], one per
/// line, each strictly decoded and of one of [`TEST_SCHEMAS`]. The error names the file and the line.
fn read_events(path: &Path) -> Result<Vec<Event>, String> {
    let bytes = read_capped(path, MAX_TEST_FILE_BYTES)?;
    let body = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    if body.is_empty() {
        return Err(format!(
            "{}: holds no events: a test file holds one {SCHEMA_VERSION} event per line",
            show(path)
        ));
    }
    let lines: Vec<&[u8]> = body.split(|&byte| byte == b'\n').collect();
    if lines.len() > MAX_TEST_EVENTS {
        return Err(format!(
            "{}: {} lines, the maximum is {MAX_TEST_EVENTS} events",
            show(path),
            lines.len()
        ));
    }
    let mut events = Vec::with_capacity(lines.len());
    for (number, line) in (1..).zip(lines) {
        let at = format!("{}:{number}", show(path));
        if line.is_empty() {
            return Err(format!(
                "{at}: empty line: one event per line, no blank lines"
            ));
        }
        let not_event = |error: &dyn std::fmt::Display| {
            let error = error.to_string();
            format!(
                "{at}: not a valid {SCHEMA_VERSION} event: {}",
                escaped(&error)
            )
        };
        let version: Version = serde_json::from_slice(line).map_err(|e| not_event(&e))?;
        if !TEST_SCHEMAS.contains(&version.schema.as_str()) {
            return Err(format!(
                "{at}: the event is {:?}, test events are one of {}",
                version.schema,
                TEST_SCHEMAS.join(", ")
            ));
        }
        events.push(Event::from_json(line).map_err(|e| not_event(&e))?);
    }
    Ok(events)
}

/// Fails on every `<ID>.tests` folder whose rule file does not exist.
fn check_orphans(root: &Path, rules: &[LoadedRule], failures: &mut Vec<String>) {
    let expected: BTreeSet<PathBuf> = rules
        .iter()
        .map(|loaded| loaded.file.with_extension("tests"))
        .collect();
    // The loader already refused links and any folder outside root/<domain>/.
    let domains = entries(root).unwrap_or_default();
    for (domain, _) in domains.iter().filter(|(_, file_type)| file_type.is_dir()) {
        for (path, file_type) in entries(domain).unwrap_or_default() {
            let is_tests = path
                .extension()
                .is_some_and(|extension| extension == "tests");
            if file_type.is_dir() && is_tests && !expected.contains(&path) {
                failures.push(format!(
                    "{}: test folder without a rule: {} does not exist",
                    show(&path),
                    show(&path.with_extension("toml"))
                ));
            }
        }
    }
}

/// Fails on every learning sheet that is missing or lacks one of [`LEARN_HEADINGS`]; each
/// sheet is checked once, however many rules share it.
fn check_learn(learn: &Path, rules: &[LoadedRule], failures: &mut Vec<String>) {
    let mut topics = BTreeMap::new();
    for loaded in rules {
        topics
            .entry(loaded.rule.learn().as_str())
            .or_insert(loaded.rule.id());
    }
    for (topic, id) in topics {
        let path = learn.join(format!("{topic}.md"));
        if fs::symlink_metadata(&path).is_err() {
            failures.push(format!(
                "{}: missing learning sheet: {id} has learn = \"{topic}\"; write it with the five \
                 sections of learn/README.md",
                show(&path)
            ));
            continue;
        }
        let text = match read_text(&path) {
            Ok(text) => text,
            Err(problem) => {
                failures.push(problem);
                continue;
            }
        };
        let missing: Vec<String> = LEARN_HEADINGS
            .into_iter()
            .filter(|heading| !text.lines().any(|line| line == *heading))
            .map(|heading| format!("\"{heading}\""))
            .collect();
        if !missing.is_empty() {
            failures.push(format!(
                "{}: missing the headings {}: every sheet has the five sections of learn/README.md, written \
                 exactly",
                show(&path),
                missing.join(", ")
            ));
        }
    }
}

/// Fails on every rule whose ID the catalogue does not mention.
fn check_features(features: &Path, rules: &[LoadedRule], failures: &mut Vec<String>) {
    let text = match read_text(features) {
        Ok(text) => text,
        Err(problem) => {
            failures.push(problem);
            return;
        }
    };
    for loaded in rules {
        let id = loaded.rule.id().as_str();
        if !mentions(&text, id) {
            failures.push(format!(
                "{}: {id} is not in {}: add it to the catalogue",
                show(&loaded.file),
                show(features)
            ));
        }
    }
}

/// Whether `text` holds `id` as a whole word: `TW-IDN-001` is not in `TW-IDN-0010`.
fn mentions(text: &str, id: &str) -> bool {
    let part_of_id = |c: char| c.is_ascii_alphanumeric() || c == '-';
    text.match_indices(id).any(|(start, _)| {
        let before = text[..start].chars().next_back();
        let after = text[start + id.len()..].chars().next();
        !before.is_some_and(part_of_id) && !after.is_some_and(part_of_id)
    })
}

/// The entries of the folder `path` with their types, in name order.
fn entries(path: &Path) -> Result<Vec<(PathBuf, FileType)>, String> {
    let cannot_read = |error: std::io::Error| format!("{}: cannot read: {error}", show(path));
    let mut entries = Vec::new();
    for entry in fs::read_dir(path).map_err(cannot_read)? {
        let entry = entry.map_err(cannot_read)?;
        entries.push((entry.path(), entry.file_type().map_err(cannot_read)?));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

/// A regular file (never a link) of at most `max` bytes.
fn read_capped(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let cannot_read = |error: std::io::Error| format!("{}: cannot read: {error}", show(path));
    let metadata = fs::symlink_metadata(path).map_err(cannot_read)?;
    if !metadata.is_file() {
        return Err(format!(
            "{}: not a regular file (links are not followed)",
            show(path)
        ));
    }
    if metadata.len() > max {
        return Err(format!(
            "{}: the file is {} bytes, the maximum is {max}",
            show(path),
            metadata.len()
        ));
    }
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(max + 1).read_to_end(&mut bytes))
        .map_err(cannot_read)?;
    Ok(bytes)
}

/// A UTF-8 document of at most [`MAX_DOC_BYTES`].
fn read_text(path: &Path) -> Result<String, String> {
    String::from_utf8(read_capped(path, MAX_DOC_BYTES)?)
        .map_err(|_| format!("{}: not UTF-8", show(path)))
}

fn show(path: &Path) -> String {
    path.display().to_string()
}

fn plural(count: usize, noun: &str) -> String {
    if count == 1 {
        format!("1 {noun}")
    } else {
        format!("{count} {noun}s")
    }
}
