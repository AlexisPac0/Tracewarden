//! Loading a rules tree: `<root>/<domain>/<ID>.toml`, one level of domains (ADR 0012).
//!
//! The walk never follows a symbolic link, stops past [`MAX_RULE_FILES`] rule files, skips the
//! `<ID>.tests` folders that hold test events, and ignores Markdown files. Anything else is an
//! error, so a misplaced or misnamed rule is reported instead of silently never loaded. Every
//! broken file is reported, not only the first.
//!
//! The walk checks folders and opens files through a [`TreeSource`] (ADR 0013): `tw-core`
//! passes one that only trusts what root alone can write, `cargo xtask test-rules` reads test
//! trees with [`PlainSource`].

use std::collections::BTreeMap;
use std::fs::{self, File, FileType};
use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::Digest as _;
use tw_schema::Category;
use tw_schema::alert::Sha256;

use crate::error::{RuleError, escape_message};
use crate::meta::RuleId;
use crate::rule::{MAX_RULE_FILE_BYTES, Rule};

/// Most rule files in one tree.
pub const MAX_RULE_FILES: usize = 1024;

/// Which IDs a tree may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeKind {
    /// Rules that ship or run: fixture IDs (900 to 999) are refused.
    Rules,
    /// Test fixtures: any ID.
    Fixtures,
}

/// A rule and the file it was loaded from.
#[derive(Debug, Clone)]
pub struct LoadedRule {
    /// The rule file: the tree's root joined with `<domain>/<ID>.toml`.
    pub file: PathBuf,
    /// The rule.
    pub rule: Rule,
    /// SHA-256 of the exact bytes the rule was decoded from.
    pub sha256: Sha256,
}

/// How the walk reaches the file system: what it trusts, and how it opens rule files.
///
/// The walk lists folders itself, without following links, and reads at most
/// [`MAX_RULE_FILE_BYTES`] of each file.
pub trait TreeSource {
    /// Checks `folder` (the root, then each domain folder) before it is listed.
    ///
    /// # Errors
    ///
    /// Why the folder cannot be trusted; then nothing in the tree is loaded.
    fn check_folder(&self, folder: &Path) -> Result<(), String>;

    /// Opens the rule file `file` for reading.
    ///
    /// # Errors
    ///
    /// Why the file cannot be opened or trusted; then that file alone is skipped.
    fn open_file(&self, file: &Path) -> Result<File, String>;
}

/// Reads a tree as it is, with no check of owners or permissions: for test trees.
#[derive(Debug, Clone, Copy, Default)]
pub struct PlainSource;

impl TreeSource for PlainSource {
    fn check_folder(&self, _folder: &Path) -> Result<(), String> {
        Ok(())
    }

    fn open_file(&self, file: &Path) -> Result<File, String> {
        File::open(file).map_err(|problem| format!("cannot read: {problem}"))
    }
}

/// What [`load_tree_from`] loaded, and the files it skipped.
#[derive(Debug, Clone)]
pub struct TreeLoad {
    /// The rules, in name order: domains, then files.
    pub rules: Vec<LoadedRule>,
    /// Every file skipped, with why.
    pub refused: Vec<RuleError>,
}

/// Loads every rule of the tree at `root` with [`PlainSource`], all or nothing.
///
/// # Errors
///
/// Returns every problem [`load_tree_from`] reports, whether it refused the tree or only some
/// of its files.
pub fn load_tree(root: &Path, kind: TreeKind) -> Result<Vec<LoadedRule>, Vec<RuleError>> {
    let load = load_tree_from(&PlainSource, root, kind)?;
    if load.refused.is_empty() {
        Ok(load.rules)
    } else {
        Err(load.refused)
    }
}

/// Loads the rules of the tree at `root` through `source`, skipping the files that fail.
///
/// A file is skipped when `source` cannot open it, or when it is a symbolic link, a rule file
/// outside a domain folder, a folder inside a domain folder (other than a `.tests` folder),
/// an entry that is neither a rule file nor Markdown, a file [`Rule::from_toml`] refuses, an
/// ID already loaded from an earlier file, a fixture ID in a [`TreeKind::Rules`] tree, or a rule
/// whose `[after]` names one that is not loaded or that has an `[after]` too.
///
/// # Errors
///
/// Nothing is loaded, and every problem found so far is returned, when `source` refuses the
/// root or a domain folder, when one of them cannot be read, or past [`MAX_RULE_FILES`] rule
/// files.
pub fn load_tree_from(
    source: &dyn TreeSource,
    root: &Path,
    kind: TreeKind,
) -> Result<TreeLoad, Vec<RuleError>> {
    let mut errors = Vec::new();
    let files = rule_files(source, root, &mut errors)?;
    let mut rules = Vec::new();
    let mut seen: BTreeMap<RuleId, PathBuf> = BTreeMap::new();
    for file in files {
        let (rule, sha256) = match read_rule(source, &file) {
            Ok(read) => read,
            Err(error) => {
                errors.push(error);
                continue;
            }
        };
        let id = rule.id().clone();
        if kind == TreeKind::Rules && id.is_fixture() {
            errors.push(error(
                &file,
                format!(
                    "{id}: IDs 900 to 999 are reserved for test fixtures (ADR 0012) and refused \
                     in a rules tree"
                ),
            ));
        } else if let Some(first) = seen.get(&id) {
            let first = escape_message(&first.to_string_lossy());
            errors.push(error(
                &file,
                format!("{id} is already the ID of {first}: IDs are unique across the tree"),
            ));
        } else {
            seen.insert(id, file.clone());
            rules.push(LoadedRule { file, rule, sha256 });
        }
    }
    check_after(&mut rules, &mut errors);
    Ok(TreeLoad {
        rules,
        refused: errors,
    })
}

/// Refuses the rules that name one that is not there, one that names others itself, or for `instead_of` one on other events: they would never fire, and nothing
/// would say it.
fn check_after(rules: &mut Vec<LoadedRule>, errors: &mut Vec<RuleError>) {
    let alone: BTreeMap<RuleId, Category> = rules
        .iter()
        .filter(|loaded| loaded.rule.after().is_none() && loaded.rule.instead_of().is_empty())
        .map(|loaded| (loaded.rule.id().clone(), loaded.rule.category()))
        .collect();
    rules.retain(|LoadedRule { file, rule, .. }| {
        let id = rule.id();
        let followed = rule.after().map_or(&[][..], |after| after.rules());
        let replaced = rule.instead_of();
        let message = if let Some(missing) = followed.iter().find(|id| !alone.contains_key(id)) {
            format!(
                "{id}: `after` names {missing}, which is not loaded or follows other rules itself"
            )
        } else if let Some(missing) = replaced
            .iter()
            .find(|id| alone.get(id) != Some(&rule.category()))
        {
            format!(
                "{id}: `instead_of` names {missing}, which is not loaded, names other rules itself or reads events of another category"
            )
        } else {
            return true;
        };
        errors.push(error(file, message));
        false
    });
}

/// The rule files of the tree, in name order, with every misplaced entry added to `errors`.
/// Fails at once, with `errors` and the reason, when the root or a domain folder is refused
/// or cannot be read, or past [`MAX_RULE_FILES`] rule files.
fn rule_files(
    source: &dyn TreeSource,
    root: &Path,
    errors: &mut Vec<RuleError>,
) -> Result<Vec<PathBuf>, Vec<RuleError>> {
    let domains = checked_entries(source, root).map_err(|problem| fail(errors, problem))?;
    let mut files = Vec::new();
    for (path, file_type) in domains {
        match Entry::of(&path, file_type) {
            Entry::Folder => {}
            Entry::RuleFile => {
                let message = "a rule file goes in a domain folder: rules/<domain>/<ID>.toml";
                errors.push(error(&path, message.to_owned()));
                continue;
            }
            Entry::TestFolder => {
                let message = "a test folder goes next to its rule: rules/<domain>/<ID>.tests";
                errors.push(error(&path, message.to_owned()));
                continue;
            }
            Entry::Doc => continue,
            Entry::Refused(why) => {
                errors.push(error(&path, why));
                continue;
            }
        }
        let inside = checked_entries(source, &path).map_err(|problem| fail(errors, problem))?;
        for (path, file_type) in inside {
            match Entry::of(&path, file_type) {
                Entry::RuleFile => files.push(path),
                Entry::TestFolder | Entry::Doc => {}
                Entry::Folder => {
                    let message = "folders nest one level only: rules/<domain>/<ID>.toml";
                    errors.push(error(&path, message.to_owned()));
                }
                Entry::Refused(why) => errors.push(error(&path, why)),
            }
            if files.len() > MAX_RULE_FILES {
                let message = format!("the tree holds more than {MAX_RULE_FILES} rule files");
                return Err(fail(errors, error(root, message)));
            }
        }
    }
    Ok(files)
}

/// Every error so far, then `problem`, which stops the walk.
fn fail(errors: &mut Vec<RuleError>, problem: RuleError) -> Vec<RuleError> {
    let mut all = std::mem::take(errors);
    all.push(problem);
    all
}

/// What an entry of the tree is, from its name and type (a link is never followed).
enum Entry {
    Folder,
    TestFolder,
    RuleFile,
    Doc,
    Refused(String),
}

impl Entry {
    fn of(path: &Path, file_type: FileType) -> Self {
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            return Self::Refused("the name is not UTF-8".to_owned());
        };
        if file_type.is_symlink() {
            Self::Refused("a symbolic link: the loader does not follow links".to_owned())
        } else if file_type.is_dir() && name.ends_with(".tests") {
            Self::TestFolder
        } else if file_type.is_dir() {
            Self::Folder
        } else if !file_type.is_file() {
            Self::Refused("not a regular file or folder".to_owned())
        } else if name.ends_with(".toml") {
            Self::RuleFile
        } else if name.ends_with(".md") {
            Self::Doc
        } else {
            Self::Refused("not a rule file: rule files are named <ID>.toml".to_owned())
        }
    }
}

/// Most entries read from one folder: room for [`MAX_RULE_FILES`] rules, their test folders
/// and documentation, while a folder of millions of entries is never read into memory.
const MAX_FOLDER_ENTRIES: usize = 4 * MAX_RULE_FILES;

/// The entries of the folder `path`, once `source` trusts it.
fn checked_entries(
    source: &dyn TreeSource,
    path: &Path,
) -> Result<Vec<(PathBuf, FileType)>, RuleError> {
    source
        .check_folder(path)
        .map_err(|problem| error(path, escape_message(&problem)))?;
    entries(path)
}

/// The entries of the folder `path` with their types, in name order.
fn entries(path: &Path) -> Result<Vec<(PathBuf, FileType)>, RuleError> {
    let cannot_read = |problem: std::io::Error| {
        error(
            path,
            format!("cannot read: {}", escape_message(&problem.to_string())),
        )
    };
    let mut entries = Vec::new();
    for entry in fs::read_dir(path).map_err(cannot_read)? {
        if entries.len() == MAX_FOLDER_ENTRIES {
            let message = format!("the folder holds more than {MAX_FOLDER_ENTRIES} entries");
            return Err(error(path, message));
        }
        let entry = entry.map_err(cannot_read)?;
        entries.push((entry.path(), entry.file_type().map_err(cannot_read)?));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

/// Reads and decodes one rule file opened by `source`, never more than
/// [`MAX_RULE_FILE_BYTES`] of it, and hashes the bytes read.
fn read_rule(source: &dyn TreeSource, path: &Path) -> Result<(Rule, Sha256), RuleError> {
    let cannot_read = |problem: std::io::Error| {
        error(
            path,
            format!("cannot read: {}", escape_message(&problem.to_string())),
        )
    };
    let file = source
        .open_file(path)
        .map_err(|problem| error(path, escape_message(&problem)))?;
    let size = file.metadata().map_err(cannot_read)?.len();
    if size > MAX_RULE_FILE_BYTES as u64 {
        let message = format!("the file is {size} bytes, the maximum is {MAX_RULE_FILE_BYTES}");
        return Err(error(path, message));
    }
    let mut bytes = Vec::new();
    file.take(MAX_RULE_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(cannot_read)?;
    let rule = Rule::from_toml(path, &bytes)?;
    Ok((
        rule,
        Sha256::from_bytes(sha2::Sha256::digest(&bytes).into()),
    ))
}

fn error(path: &Path, message: String) -> RuleError {
    RuleError::new(path, "", None, message)
}
