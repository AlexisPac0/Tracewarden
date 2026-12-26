//! The version is written in several files, that nothing else keeps together.

#![allow(clippy::unwrap_used, reason = "a panic fails the test")]

use std::fs;
use std::path::Path;

/// The first version in the file at `path`, after `before`.
fn version(path: &str, before: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path);
    let text = fs::read_to_string(&path).unwrap();
    let after = text.split_once(before).unwrap().1;
    after.split_once('"').unwrap().0.to_owned()
}

#[test]
fn the_application_has_the_version_of_the_rest() {
    let ours = env!("CARGO_PKG_VERSION");
    assert_eq!(version("app/src-tauri/Cargo.toml", "\nversion = \""), ours);
    for path in ["app/package.json", "app/package-lock.json"] {
        assert_eq!(version(path, "\n  \"version\": \""), ours, "{path}");
    }
}
