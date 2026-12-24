//! The public rules loader trusts only what root alone can write, from `/` down (ADR 0013).
//! A folder anyone can write is refused whoever runs the test, root included.

#![cfg(unix)]
// Windows has its own tests, in `src/rules/windows.rs`.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use tw_core::rules;

#[test]
fn a_folder_anyone_can_write_loads_nothing_and_says_why() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("rules");
    fs::create_dir_all(dir.join("identity")).unwrap();
    fs::write(
        dir.join("identity/TW-IDN-001.toml"),
        "format = \"tw.rule/1\"",
    )
    .unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
    let load = rules::load(&dir);
    assert!(load.rules.is_empty());
    let first = &load.refused[0];
    assert!(
        first.reason.contains("writable by group or others") || first.reason.contains("owned by"),
        "{first:?}"
    );
}

#[test]
fn a_missing_folder_loads_nothing_and_says_why() {
    let load = rules::load(std::path::Path::new("/nonexistent-tracewarden-rules"));
    assert!(load.rules.is_empty());
    assert_eq!(load.refused.len(), 1);
    // `/` itself passed: it is root's and only root can write it.
    assert_eq!(
        load.refused[0].file,
        std::path::Path::new("/nonexistent-tracewarden-rules")
    );
    assert!(
        load.refused[0].reason.contains("does not exist"),
        "{:?}",
        load.refused
    );
}
