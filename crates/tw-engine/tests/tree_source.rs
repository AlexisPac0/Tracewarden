//! Loading a rules tree through a source (ADR 0013): the source checks every folder before it
//! is listed and opens every rule file; a folder it refuses means nothing loads, a file it
//! refuses is skipped; files the engine refuses are skipped too; every loaded rule carries the
//! SHA-256 of the bytes read.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::cell::RefCell;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tw_engine::{MAX_RULE_FILES, PlainSource, TreeKind, TreeLoad, TreeSource, load_tree_from};

/// A valid rule file for `id`.
fn rule_text(id: &str) -> String {
    format!(
        "format = \"tw.rule/1\"\nid = \"{id}\"\ntitle = \"t\"\nseverity = \"low\"\n\
         attack = [\"T1110\"]\nlearn = \"ssh-bruteforce\"\ncategory = \"authentication\"\n\
         \n[[match]]\nfield = \"target.outcome\"\nequals = \"failure\"\n"
    )
}

/// Writes `text` at `relative` under `root`, creating its folders.
fn write(root: &Path, relative: &str, text: &str) -> PathBuf {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, text).unwrap();
    path
}

/// A source that refuses the folders and files it is told to, and records every call.
#[derive(Default)]
struct Picky {
    refused_folders: Vec<PathBuf>,
    refused_files: Vec<PathBuf>,
    calls: RefCell<Vec<String>>,
}

impl TreeSource for Picky {
    fn check_folder(&self, folder: &Path) -> Result<(), String> {
        self.calls
            .borrow_mut()
            .push(format!("folder {}", as_text(folder)));
        if self.refused_folders.iter().any(|f| f == folder) {
            return Err("writable by group or others".to_owned());
        }
        Ok(())
    }

    fn open_file(&self, file: &Path) -> Result<File, String> {
        self.calls
            .borrow_mut()
            .push(format!("file {}", as_text(file)));
        if self.refused_files.iter().any(|f| f == file) {
            return Err("owned by uid 1000, not by root".to_owned());
        }
        File::open(file).map_err(|error| error.to_string())
    }
}

/// A path as Linux writes it.
fn as_text(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

fn messages(load: &TreeLoad) -> Vec<String> {
    load.refused.iter().map(ToString::to_string).collect()
}

fn ids(load: &TreeLoad) -> Vec<&str> {
    load.rules.iter().map(|r| r.rule.id().as_str()).collect()
}

#[test]
fn every_folder_is_checked_before_any_file_is_opened_and_every_file_opened_by_the_source() {
    // So a refused folder stops the load before a single file of the tree is opened.
    let tree = TempDir::new().unwrap();
    let root = tree.path();
    let one = write(root, "identity/TW-IDN-001.toml", &rule_text("TW-IDN-001"));
    write(root, "identity/README.md", "# not opened");
    write(
        root,
        "identity/TW-IDN-001.tests/positive-1.jsonl",
        "not opened",
    );
    let two = write(root, "network/TW-NET-001.toml", &rule_text("TW-NET-001"));
    let source = Picky::default();
    let load = load_tree_from(&source, root, TreeKind::Rules).unwrap();
    assert_eq!(ids(&load), ["TW-IDN-001", "TW-NET-001"]);
    assert!(load.refused.is_empty());
    let show = as_text;
    assert_eq!(
        *source.calls.borrow(),
        [
            format!("folder {}", show(root)),
            format!("folder {}", show(&root.join("identity"))),
            format!("folder {}", show(&root.join("network"))),
            format!("file {}", show(&one)),
            format!("file {}", show(&two)),
        ]
    );
}

#[test]
fn each_rule_carries_the_sha256_of_its_file() {
    let tree = TempDir::new().unwrap();
    let text = format!("{}# a comment changes the hash\n", rule_text("TW-IDN-001"));
    write(tree.path(), "identity/TW-IDN-001.toml", &text);
    write(
        tree.path(),
        "network/TW-NET-001.toml",
        &rule_text("TW-NET-001"),
    );
    let load = load_tree_from(&PlainSource, tree.path(), TreeKind::Rules).unwrap();
    for (loaded, bytes) in load.rules.iter().zip([text, rule_text("TW-NET-001")]) {
        let expected: [u8; 32] = Sha256::digest(bytes.as_bytes()).into();
        assert_eq!(loaded.sha256.as_bytes(), &expected);
    }
    assert_ne!(load.rules[0].sha256, load.rules[1].sha256);
}

#[test]
fn a_refused_folder_means_nothing_loads() {
    let tree = TempDir::new().unwrap();
    let root = tree.path();
    write(root, "identity/TW-IDN-001.toml", &rule_text("TW-IDN-001"));
    write(root, "network/TW-NET-001.toml", &rule_text("TW-NET-001"));
    for folder in [root.to_path_buf(), root.join("network")] {
        let source = Picky {
            refused_folders: vec![folder.clone()],
            ..Picky::default()
        };
        let errors = load_tree_from(&source, root, TreeKind::Rules).unwrap_err();
        let shown: Vec<String> = errors.iter().map(ToString::to_string).collect();
        assert!(
            shown
                .iter()
                .map(|error| error.replace("\\\\", "\\"))
                .any(|e| e.starts_with(&format!("{}: ", folder.display()))
                    && e.contains("writable by group or others")),
            "{shown:?}"
        );
    }
}

#[test]
fn a_folder_that_cannot_be_read_means_nothing_loads() {
    let tree = TempDir::new().unwrap();
    let root = tree.path();
    write(root, "identity/TW-IDN-001.toml", &rule_text("TW-IDN-001"));
    for n in 0..=4 * MAX_RULE_FILES {
        write(root, &format!("network/{n}.md"), "");
    }
    let errors = load_tree_from(&PlainSource, root, TreeKind::Rules).unwrap_err();
    assert!(errors[0].to_string().contains("more than 4096 entries"));
    let errors = load_tree_from(&PlainSource, &root.join("nowhere"), TreeKind::Rules);
    assert!(errors.unwrap_err()[0].to_string().contains("cannot read"));
}

#[test]
fn too_many_rule_files_means_nothing_loads() {
    let tree = TempDir::new().unwrap();
    let root = tree.path();
    for n in 0..=MAX_RULE_FILES {
        let (domain, number) = if n < 1000 {
            ("AA", n)
        } else {
            ("BB", n - 1000)
        };
        let id = format!("TW-{domain}-{number:03}");
        write(root, &format!("{domain}/{id}.toml"), &rule_text(&id));
    }
    write(root, "AA/notes.txt", "misplaced");
    let errors = load_tree_from(&PlainSource, root, TreeKind::Fixtures).unwrap_err();
    // What was found before the walk stopped is kept, then why it stopped.
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors[0].to_string().contains("not a rule file"));
    assert!(errors[1].to_string().contains("more than 1024 rule files"));
}

#[test]
fn a_refused_or_broken_file_is_skipped_and_the_others_load() {
    let tree = TempDir::new().unwrap();
    let root = tree.path();
    write(root, "identity/TW-IDN-001.toml", &rule_text("TW-IDN-001"));
    let unsafe_file = write(root, "identity/TW-IDN-002.toml", &rule_text("TW-IDN-002"));
    write(
        root,
        "identity/TW-IDN-003.toml",
        "format = \"tw.rule/1\"\nid = ",
    );
    write(root, "identity/notes.txt", "misplaced");
    write(root, "network/TW-IDN-001.toml", &rule_text("TW-IDN-001"));
    write(root, "network/TW-NET-901.toml", &rule_text("TW-NET-901"));
    write(root, "network/TW-NET-001.toml", &rule_text("TW-NET-001"));
    let source = Picky {
        refused_files: vec![unsafe_file],
        ..Picky::default()
    };
    let load = load_tree_from(&source, root, TreeKind::Rules).unwrap();
    assert_eq!(ids(&load), ["TW-IDN-001", "TW-NET-001"]);
    let errors = messages(&load);
    let expect = |parts: &[&str]| {
        assert!(
            errors
                .iter()
                // Windows separates folders its own way.
                .map(|error| error.replace("\\\\", "/"))
                .any(|e| parts.iter().all(|p| e.contains(p))),
            "no {parts:?} in {errors:?}"
        );
    };
    expect(&["identity/TW-IDN-002.toml", "owned by uid 1000, not by root"]);
    expect(&["identity/TW-IDN-003.toml:2:"]);
    expect(&["identity/notes.txt", "not a rule file"]);
    expect(&["network/TW-IDN-001.toml", "unique"]);
    expect(&["network/TW-NET-901.toml", "900 to 999"]);
    assert_eq!(errors.len(), 5, "{errors:?}");
}

#[test]
fn a_source_message_is_escaped() {
    /// Refuses folders when `folders` is set, files otherwise, with control characters.
    struct Hostile {
        folders: bool,
    }
    impl TreeSource for Hostile {
        fn check_folder(&self, _: &Path) -> Result<(), String> {
            if self.folders {
                return Err("bad\u{1b}[2J\u{202e}".to_owned());
            }
            Ok(())
        }
        fn open_file(&self, _: &Path) -> Result<File, String> {
            Err("bad\u{1b}[2J\u{202e}".to_owned())
        }
    }
    let tree = TempDir::new().unwrap();
    write(
        tree.path(),
        "identity/TW-IDN-001.toml",
        &rule_text("TW-IDN-001"),
    );
    let load = load_tree_from(&Hostile { folders: false }, tree.path(), TreeKind::Rules).unwrap();
    let errors = load_tree_from(&Hostile { folders: true }, tree.path(), TreeKind::Rules);
    for message in [load.refused[0].message(), errors.unwrap_err()[0].message()] {
        assert!(
            !message.contains('\u{1b}') && !message.contains('\u{202e}'),
            "{message}"
        );
        assert!(message.contains("bad"), "{message}");
    }
}
