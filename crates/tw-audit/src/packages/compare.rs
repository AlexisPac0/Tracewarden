//! One file, and what its package said of it.

use std::io::{self, Read as _};
use std::os::unix::fs::MetadataExt as _;

use md5::Md5;
use nix::errno::Errno;
use nix::fcntl::OFlag;
use sha2::Digest;

use super::tree::Tree;
use super::{Change, Content, Expected};

/// The kind of a file, in `st_mode`, and the ordinary one.
const KIND: u32 = 0o170_000;
const FILE: u32 = 0o100_000;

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
    let kind = expected.mode.map_or(FILE, |mode| mode & KIND);
    if meta.mode() & KIND != kind {
        // What follows would compare a link with a file.
        return Seen::Changed(vec![Change::Kind]);
    }
    let is_same = match &expected.content {
        Content::Md5(sum) => hash::<Md5>(tree, &expected.path).map(|found| found == sum),
    };
    match is_same {
        Ok(true) => {}
        Ok(false) => changes.push(Change::Content),
        Err(_) => return Seen::Unreadable,
    }
    if let Some(mode) = expected.mode {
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
