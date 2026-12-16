//! Loading a rules tree: `<root>/<domain>/<ID>.toml`, one level of domains (ADR 0012).
//!
//! The walk never follows a symbolic link, stops past [`MAX_RULE_FILES`] rule files, skips the
//! `<ID>.tests` folders that hold test events, and ignores Markdown files. Anything else is an
//! error, so a misplaced or misnamed rule is reported instead of silently never loaded. Every
//! broken file is reported, not only the first.

use std::collections::BTreeMap;
use std::fs::{self, File, FileType};
use std::io::Read;
use std::path::{Path, PathBuf};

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
    /// The rule file, under the tree's root.
    pub file: PathBuf,
    /// The rule.
    pub rule: Rule,
}

/// Loads every rule of the tree at `root`, in name order: domains, then files.
///
/// # Errors
///
/// Returns every problem found, each naming its file: a folder that cannot be read, a symbolic
/// link, a rule file outside a domain folder, a folder inside a domain folder (other than a
/// `.tests` folder), an entry that is neither a rule file nor Markdown, more than
/// [`MAX_RULE_FILES`] rule files, a file [`Rule::from_toml`] refuses, an ID used twice, or a
/// fixture ID in a [`TreeKind::Rules`] tree.
pub fn load_tree(root: &Path, kind: TreeKind) -> Result<Vec<LoadedRule>, Vec<RuleError>> {
    let mut errors = Vec::new();
    let files = rule_files(root, &mut errors)?;
    let mut rules = Vec::new();
    let mut seen: BTreeMap<RuleId, PathBuf> = BTreeMap::new();
    for file in files {
        let rule = match read_rule(&file) {
            Ok(rule) => rule,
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
            rules.push(LoadedRule { file, rule });
        }
    }
    if errors.is_empty() {
        Ok(rules)
    } else {
        Err(errors)
    }
}

/// The rule files of the tree, in name order, with every misplaced entry added to `errors`.
/// Fails at once when `root` cannot be read or past [`MAX_RULE_FILES`] rule files.
fn rule_files(root: &Path, errors: &mut Vec<RuleError>) -> Result<Vec<PathBuf>, Vec<RuleError>> {
    let domains = entries(root).map_err(|problem| vec![problem])?;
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
        let inside = match entries(&path) {
            Ok(inside) => inside,
            Err(problem) => {
                errors.push(problem);
                continue;
            }
        };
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
                return Err(vec![error(root, message)]);
            }
        }
    }
    Ok(files)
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

/// Reads and decodes one rule file, never more than [`MAX_RULE_FILE_BYTES`] of it.
fn read_rule(path: &Path) -> Result<Rule, RuleError> {
    let cannot_read = |problem: std::io::Error| {
        error(
            path,
            format!("cannot read: {}", escape_message(&problem.to_string())),
        )
    };
    let file = File::open(path).map_err(cannot_read)?;
    let size = file.metadata().map_err(cannot_read)?.len();
    if size > MAX_RULE_FILE_BYTES as u64 {
        let message = format!("the file is {size} bytes, the maximum is {MAX_RULE_FILE_BYTES}");
        return Err(error(path, message));
    }
    let mut bytes = Vec::new();
    file.take(MAX_RULE_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(cannot_read)?;
    Rule::from_toml(path, &bytes)
}

fn error(path: &Path, message: String) -> RuleError {
    RuleError::new(path, "", None, message)
}
