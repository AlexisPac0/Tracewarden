//! One file, and what its package said of it.

use std::io::{self, Read as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;

use md5::Md5;
use nix::errno::Errno;
use nix::fcntl::{OFlag, readlinkat};
use sha2::{Digest, Sha256, Sha512};

use super::{Change, Content, Expected};
use crate::tree::Tree;

/// The kind of a file, in `st_mode`, and those that matter here.
pub(super) const KIND: u32 = 0o170_000;
pub(super) const FILE: u32 = 0o100_000;
pub(super) const LINK: u32 = 0o120_000;

/// To run with the rights of the owner, or of the group.
const SETUID: u32 = 0o6000;

/// Everyone can write.
const WRITABLE_BY_ALL: u32 = 0o002;

pub(super) enum Seen {
    Same,
    Changed(Vec<Change>),
    Missing,
    Unreadable,
}

/// Looks at the file that `expected` describes. `root_uid` is the uid of root on the machine.
pub(super) fn look(tree: &Tree, expected: &Expected, root_uid: u32) -> Seen {
    // Holds the file without opening it: a pipe or a device is not disturbed.
    let held = match tree.at(&expected.path, OFlag::O_PATH) {
        Ok(held) => held,
        Err(Errno::ENOENT | Errno::ENOTDIR) => return Seen::Missing,
        Err(_) => return Seen::Unreadable,
    };
    let Ok(meta) = held.metadata() else {
        return Seen::Unreadable;
    };
    let mut changes = Vec::new();
    if meta.mode() & KIND != expected.kind {
        // What follows would compare a link with a file.
        return Seen::Changed(vec![Change::Kind]);
    }
    let is_same = match &expected.content {
        Content::Unknown => Ok(true),
        Content::Link(target) => readlinkat(&held, "")
            .map(|found| found.as_bytes() == target)
            .map_err(io::Error::from),
        Content::Md5(sum) => hash::<Md5>(tree, &expected.path).map(|found| found == sum),
        Content::Sha256(sum) => hash::<Sha256>(tree, &expected.path).map(|found| found == sum),
        Content::Sha512(sum) => hash::<Sha512>(tree, &expected.path).map(|found| found == sum[..]),
    };
    match is_same {
        Ok(true) => {}
        Ok(false) => changes.push(Change::Content),
        Err(_) => return Seen::Unreadable,
    }
    if let Some(mode) = expected.permissions {
        let added = meta.mode() & !mode;
        if added & SETUID != 0 {
            changes.push(Change::Setuid);
        }
        if added & WRITABLE_BY_ALL != 0 {
            changes.push(Change::WritableByAll);
        }
    }
    if expected.of_root && meta.uid() != root_uid {
        changes.push(Change::Owner);
    }
    if changes.is_empty() {
        Seen::Same
    } else {
        Seen::Changed(changes)
    }
}

/// Whether `path` is a link made by `alternatives`, which lets the owner choose between programs that do the same.
pub(super) fn is_a_choice(tree: &Tree, path: &[u8]) -> bool {
    let link = tree
        .at(path, OFlag::O_PATH)
        .and_then(|held| readlinkat(&held, ""));
    link.is_ok_and(|to| {
        let name = to.as_bytes().strip_prefix(b"/etc/alternatives/");
        name.is_some_and(|name| !name.is_empty() && !name.contains(&b'/'))
    })
}

/// The hash of an ordinary file.
fn hash<D: Digest>(tree: &Tree, path: &[u8]) -> io::Result<Vec<u8>> {
    // Not to wait, should it have become a pipe since it was looked at.
    let mut file = tree.at(path, OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_NOCTTY)?;
    let mut hasher = D::new();
    let mut chunk = vec![0_u8; 128 * 1024];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => return Ok(hasher.finalize().to_vec()),
            Ok(len) => hasher.update(&chunk[..len]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}
