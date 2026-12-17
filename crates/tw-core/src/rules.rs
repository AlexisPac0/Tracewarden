//! Loading the rules tree at start, trusting only what root alone can write (ADR 0013).
//!
//! - Every component of the configured path, from `/` down, must be a folder (never a symbolic
//!   link) owned by root and not writable by group or others.
//! - Every folder of the tree is opened with `O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK` and checked
//!   with `fstat` on the open descriptor, by the same rules.
//! - Every rule file is opened with `O_NOFOLLOW | O_NONBLOCK` and checked with `fstat` before a
//!   byte is read: a regular file, owned by root, not writable by group or others, at most
//!   [`MAX_RULE_FILE_BYTES`]. The engine then reads and hashes that same descriptor.
//!
//! Loading never fails as a whole: a path or folder that fails means no rule is loaded, a file
//! that fails is skipped, and [`RulesLoad::refused`] says what and why.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use nix::libc;
use tw_engine::{LoadedRule, MAX_RULE_FILE_BYTES, RuleError, TreeKind, TreeSource, load_tree_from};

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
    let trust = Trust {
        anchor: PathBuf::from("/"),
        owner: 0,
    };
    load_with(dir, &trust)
}

/// Where trust starts and who must own every folder and file: `/` and root, except in tests.
#[derive(Debug, Clone)]
pub(crate) struct Trust {
    /// The first folder checked; the configured path must be under it.
    pub(crate) anchor: PathBuf,
    /// The uid that must own every folder and file.
    pub(crate) owner: u32,
}

pub(crate) fn load_with(dir: &Path, trust: &Trust) -> RulesLoad {
    let refused_tree = |refused: Vec<RefusedFile>| RulesLoad {
        rules: Vec::new(),
        refused,
    };
    if let Err(refused) = check_path(dir, trust) {
        return refused_tree(vec![refused]);
    }
    let source = RootOwned { owner: trust.owner };
    match load_tree_from(&source, dir, TreeKind::Rules) {
        Ok(load) => RulesLoad {
            rules: load.rules,
            refused: load.refused.iter().map(RefusedFile::from).collect(),
        },
        Err(errors) => refused_tree(errors.iter().map(RefusedFile::from).collect()),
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

/// Checks every component of `dir`, from the anchor down, with `lstat`: none may be a symbolic
/// link (`O_NOFOLLOW` only protects the last one), and each must be a folder only the owner can
/// write, or whoever can write it could rename the rules folder and plant another.
fn check_path(dir: &Path, trust: &Trust) -> Result<(), RefusedFile> {
    let refuse = |file: &Path, reason: String| RefusedFile {
        file: file.to_path_buf(),
        reason,
    };
    let odd = dir
        .as_os_str()
        .as_bytes()
        .split(|byte| *byte == b'/')
        .any(|part| part == b"." || part == b"..");
    let relative = match dir.strip_prefix(&trust.anchor) {
        Ok(relative) if !odd => relative,
        _ => {
            let reason = "the rules folder must be an absolute path without `.` or `..`";
            return Err(refuse(dir, reason.to_owned()));
        }
    };
    let mut current = trust.anchor.clone();
    check_component(&current, trust.owner).map_err(|reason| refuse(&current, reason))?;
    for part in relative.components() {
        current.push(part);
        check_component(&current, trust.owner).map_err(|reason| refuse(&current, reason))?;
    }
    Ok(())
}

fn check_component(path: &Path, owner: u32) -> Result<(), String> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| describe(&error))?;
    if metadata.file_type().is_symlink() {
        return Err(LINK.to_owned());
    }
    if !metadata.is_dir() {
        return Err("not a folder".to_owned());
    }
    check_owner_and_mode(metadata.uid(), metadata.mode(), owner)
}

const LINK: &str = "a symbolic link: the rules loader never follows links";

/// An open error in words; the path is not repeated, the caller names it.
fn describe(error: &io::Error) -> String {
    match error.raw_os_error() {
        Some(libc::ELOOP) => LINK.to_owned(),
        Some(libc::ENOTDIR) => "not a folder".to_owned(),
        Some(libc::ENOENT) => "does not exist".to_owned(),
        _ => format!("cannot open: {error}"),
    }
}

/// Only `owner` may own it, and neither group nor others may write it.
pub(crate) fn check_owner_and_mode(uid: u32, mode: u32, owner: u32) -> Result<(), String> {
    if uid != owner {
        let expected = if owner == 0 {
            "root".to_owned()
        } else {
            format!("uid {owner}")
        };
        return Err(format!("owned by uid {uid}, not by {expected}"));
    }
    if mode & 0o022 != 0 {
        return Err(format!(
            "writable by group or others (mode {:04o})",
            mode & 0o7777
        ));
    }
    Ok(())
}

/// Opens folders and files without following links or blocking, and checks the open
/// descriptor, so what is checked is what is read.
pub(crate) struct RootOwned {
    /// The uid that must own every folder and file.
    pub(crate) owner: u32,
}

impl RootOwned {
    fn open(path: &Path, flags: libc::c_int) -> Result<File, String> {
        OpenOptions::new()
            .read(true)
            .custom_flags(flags | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|error| describe(&error))
    }
}

impl TreeSource for RootOwned {
    fn check_folder(&self, folder: &Path) -> Result<(), String> {
        let open = Self::open(folder, libc::O_DIRECTORY).map_err(|reason| {
            // With O_DIRECTORY, Linux reports a link as "not a directory": say which it is.
            // The open alone decides; this only words the refusal.
            let link = std::fs::symlink_metadata(folder).is_ok_and(|m| m.file_type().is_symlink());
            if link { LINK.to_owned() } else { reason }
        })?;
        let metadata = open.metadata().map_err(|error| describe(&error))?;
        if !metadata.is_dir() {
            return Err("not a folder".to_owned());
        }
        check_owner_and_mode(metadata.uid(), metadata.mode(), self.owner)
    }

    fn open_file(&self, file: &Path) -> Result<File, String> {
        let open = Self::open(file, 0)?;
        let metadata = open.metadata().map_err(|error| describe(&error))?;
        if !metadata.is_file() {
            return Err("not a regular file".to_owned());
        }
        check_owner_and_mode(metadata.uid(), metadata.mode(), self.owner)?;
        if metadata.len() > MAX_RULE_FILE_BYTES as u64 {
            return Err(format!(
                "the file is {} bytes, the maximum is {MAX_RULE_FILE_BYTES}",
                metadata.len()
            ));
        }
        Ok(open)
    }
}

#[cfg(test)]
mod tests;
