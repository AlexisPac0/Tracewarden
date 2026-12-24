//! What root alone can write, on Linux: owners and modes.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use nix::libc;
use tw_engine::{MAX_RULE_FILE_BYTES, TreeKind, TreeSource, load_tree_from};

use super::{RefusedFile, RulesLoad};

/// Loads the rules tree at `dir`, trusting only folders and files root alone can write.
pub(super) fn load(dir: &Path) -> RulesLoad {
    let trust = Trust {
        anchor: PathBuf::from("/"),
        owner: 0,
    };
    load_with(dir, &trust)
}

/// Where trust starts and who must own every folder and file: `/` and root, except in tests.
#[derive(Debug, Clone)]
pub(super) struct Trust {
    /// The first folder checked; the configured path must be under it.
    pub(super) anchor: PathBuf,
    /// The uid that must own every folder and file.
    pub(super) owner: u32,
}

pub(super) fn load_with(dir: &Path, trust: &Trust) -> RulesLoad {
    if let Err(refused) = check_path(dir, trust) {
        return RulesLoad::nothing(vec![refused]);
    }
    let source = RootOwned { owner: trust.owner };
    match load_tree_from(&source, dir, TreeKind::Rules) {
        Ok(load) => RulesLoad {
            rules: load.rules,
            refused: load.refused.iter().map(RefusedFile::from).collect(),
        },
        Err(errors) => RulesLoad::nothing(errors.iter().map(RefusedFile::from).collect()),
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
pub(super) fn check_owner_and_mode(uid: u32, mode: u32, owner: u32) -> Result<(), String> {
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
pub(super) struct RootOwned {
    /// The uid that must own every folder and file.
    pub(super) owner: u32,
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
#[path = "tests.rs"]
mod tests;
