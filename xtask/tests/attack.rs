//! The numbers of ATT&CK that we write are in use.

#![allow(clippy::unwrap_used, reason = "a panic fails the test")]

use std::fs;
use std::path::{Path, PathBuf};

use xtask::attack::{numbers, technique, techniques};

#[test]
fn the_list_is_read_whole() {
    assert_eq!(techniques().count(), 706);
    let one = technique("T1110.001").unwrap();
    assert_eq!(one.name, "Password Guessing");
    assert_eq!(one.tactics, "credential-access");
    assert!(one.is_for_a_pc);
    // Numbers that version 19 replaced.
    assert_eq!(technique("T1562.001"), None);
    assert_eq!(technique("T1070.001"), None);
}

#[test]
fn numbers_are_found_in_a_text() {
    let text = "[T1110.001](https://x/T1110/001/), T1685. Not T111, T11100, T1110.1 or AT1110";
    let found: Vec<&str> = numbers(text).collect();
    assert_eq!(found, ["T1110.001", "T1110", "T1685"]);
}

/// Every file under `folder` with this extension.
fn files(folder: &Path, extension: &str, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, extension, found);
        } else if path.extension().is_some_and(|one| one == extension) {
            found.push(path);
        }
    }
}

#[test]
fn rules_sheets_and_documents_only_name_techniques_in_use() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut found = Vec::new();
    files(&root.join("rules"), "toml", &mut found);
    files(&root.join("learn"), "md", &mut found);
    files(&root.join("docs"), "md", &mut found);
    assert!(found.len() > 100, "{}", found.len());
    let mut gone = Vec::new();
    for path in found {
        let text = fs::read_to_string(&path).unwrap();
        for number in numbers(&text) {
            if technique(number).is_none() {
                gone.push(format!("{}: {number}", path.display()));
            }
        }
    }
    assert!(gone.is_empty(), "{}", gone.join("\n"));
}
