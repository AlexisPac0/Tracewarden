//! The page that says what is seen says the truth of today.

#![allow(clippy::unwrap_used, reason = "a panic fails the test")]

use std::fs;
use std::path::Path;

use xtask::coverage::{PAGE, write};

#[test]
fn the_page_is_up_to_date() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let page = fs::read_to_string(root.join(PAGE)).unwrap();
    let today = write(&page, &root.join("rules")).unwrap();
    assert!(page == today, "run `cargo xtask coverage`");
    for tactic in [
        "### Coming in",
        "### Taking passwords and keys",
        "### Destroying",
    ] {
        assert!(page.contains(tactic), "{tactic}");
    }
}

#[test]
fn a_page_without_the_mark_is_not_overwritten() {
    let rules = Path::new(env!("CARGO_MANIFEST_DIR")).join("../rules");
    assert!(write("# Mine", &rules).unwrap_err().contains("has no line"));
}
