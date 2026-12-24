//! Loading the rules tree at start, trusting only what root alone can write (ADR 0013).
//!
//! - Every component of the configured path, from `/` down, must be a folder (never a symbolic
//!   link) owned by root and not writable by group or others.
//! - Every folder of the tree is opened with `O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK` and checked
//!   with `fstat` on the open descriptor, by the same rules.
//! - Every rule file is opened with `O_NOFOLLOW | O_NONBLOCK` and checked with `fstat` before a
//!   byte is read: a regular file, owned by root, not writable by group or others, at most
//!   [`MAX_RULE_FILE_BYTES`](tw_engine::MAX_RULE_FILE_BYTES). The engine then reads and hashes that same descriptor.
//!
//! Loading never fails as a whole: a path or folder that fails means no rule is loaded, a file
//! that fails is skipped, and [`RulesLoad::refused`] says what and why.
//!
//! That is Linux. On Windows the access lists say who can write (ADR 0031).

use std::path::{Path, PathBuf};

use tw_engine::{LoadedRule, RuleError};

#[cfg_attr(unix, path = "rules/linux.rs")]
#[cfg_attr(windows, path = "rules/windows.rs")]
mod trust;

/// What [`load`] loaded, and what it refused.
#[derive(Debug, Clone)]
pub struct RulesLoad {
    /// The rules, in name order; empty when the tree itself was refused.
    pub rules: Vec<LoadedRule>,
    /// Every folder or file refused, with why; empty when everything loaded.
    pub refused: Vec<RefusedFile>,
}

/// A folder or file the loader refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedFile {
    /// The folder or file. Its name is untrusted: escape it before showing it.
    pub file: PathBuf,
    /// Why, with the line and column for an error inside a rule file; already escaped.
    pub reason: String,
}

/// Loads the rules tree at `dir`, trusting only folders and files root alone can write.
#[must_use]
pub fn load(dir: &Path) -> RulesLoad {
    trust::load(dir)
}

impl RulesLoad {
    /// Nothing loaded.
    fn nothing(refused: Vec<RefusedFile>) -> Self {
        Self {
            rules: Vec::new(),
            refused,
        }
    }
}

impl From<&RuleError> for RefusedFile {
    fn from(error: &RuleError) -> Self {
        let reason = match error.position() {
            Some(at) => format!(
                "line {}, column {}: {}",
                at.line,
                at.column,
                error.message()
            ),
            None => error.message().to_owned(),
        };
        Self {
            file: error.file().to_path_buf(),
            reason,
        }
    }
}
