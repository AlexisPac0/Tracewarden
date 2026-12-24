//! Loading a rules tree: `rules/<domain>/<ID>.toml` only, at most 1024 files, no symlinks,
//! `.tests` folders skipped, unique IDs, fixture IDs only in fixture trees, and every broken
//! file reported.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::symlink;
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use tempfile::TempDir;
use tw_engine::{LoadedRule, MAX_RULE_FILES, RuleError, TreeKind, load_tree};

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

/// Writes a valid rule for `id` in `domain`.
fn add_rule(root: &Path, domain: &str, id: &str) -> PathBuf {
    write(root, &format!("{domain}/{id}.toml"), &rule_text(id))
}

fn loaded(root: &Path, kind: TreeKind) -> Vec<LoadedRule> {
    match load_tree(root, kind) {
        Ok(rules) => rules,
        Err(errors) => panic!("refused: {}", lines(&errors)),
    }
}

fn refused(root: &Path, kind: TreeKind) -> Vec<String> {
    match load_tree(root, kind) {
        Ok(rules) => panic!("accepted {} rules", rules.len()),
        Err(errors) => errors.iter().map(ToString::to_string).collect(),
    }
}

fn lines(errors: &[RuleError]) -> String {
    errors
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

fn ids(rules: &[LoadedRule]) -> Vec<&str> {
    rules
        .iter()
        .map(|loaded| loaded.rule.id().as_str())
        .collect()
}

/// Asserts that one of `errors` holds every part of `expected`.
fn has_error(errors: &[String], expected: &[&str]) {
    assert!(
        errors
            .iter()
            // Windows separates folders its own way.
            .map(|error| error.replace("\\\\", "/"))
            .any(|error| expected.iter().all(|part| error.contains(part))),
        "no error with {expected:?} in:\n{}",
        errors.join("\n")
    );
}

#[test]
fn loads_every_domain_in_name_order_and_skips_tests_and_docs() {
    let tree = TempDir::new().unwrap();
    let root = tree.path();
    // Neither the creation order nor its reverse is the name order: some file systems list
    // entries one way, some (tmpfs) the other.
    let auth = add_rule(root, "identity", "TW-IDN-002");
    add_rule(root, "identity", "TW-IDN-001");
    add_rule(root, "identity", "TW-IDN-003");
    add_rule(root, "execution", "TW-EXE-001");
    add_rule(root, "network", "TW-NET-001");
    write(root, "README.md", "# Rules");
    write(root, "identity/README.md", "# Identity");
    // A test folder is the rules' business of `cargo xtask test-rules`, never loaded here.
    write(
        root,
        "identity/TW-IDN-002.tests/positive-1.jsonl",
        "not a rule",
    );
    write(
        root,
        "identity/TW-IDN-002.tests/TW-IDN-003.toml",
        "not = \"a rule\"",
    );
    let rules = loaded(root, TreeKind::Rules);
    assert_eq!(
        ids(&rules),
        [
            "TW-EXE-001",
            "TW-IDN-001",
            "TW-IDN-002",
            "TW-IDN-003",
            "TW-NET-001"
        ]
    );
    assert_eq!(rules[2].file, auth);
}

#[test]
fn an_empty_tree_holds_no_rules() {
    let tree = TempDir::new().unwrap();
    assert!(loaded(tree.path(), TreeKind::Rules).is_empty());
    write(tree.path(), "README.md", "# Rules");
    fs::create_dir(tree.path().join("identity")).unwrap();
    assert!(loaded(tree.path(), TreeKind::Rules).is_empty());
}

#[test]
fn the_engine_fixture_tree_loads_as_fixtures() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rules");
    assert_eq!(ids(&loaded(&root, TreeKind::Fixtures)), ["TW-IDN-901"]);
}

#[test]
fn a_missing_tree_is_an_error() {
    let tree = TempDir::new().unwrap();
    let errors = refused(&tree.path().join("nowhere"), TreeKind::Rules);
    has_error(&errors, &["nowhere", "cannot read"]);
}

#[test]
fn rules_sit_exactly_one_level_down() {
    let tree = TempDir::new().unwrap();
    let root = tree.path();
    add_rule(root, ".", "TW-IDN-001");
    add_rule(root, "identity/ssh", "TW-IDN-002");
    let errors = refused(root, TreeKind::Rules);
    has_error(&errors, &["TW-IDN-001.toml", "rules/<domain>/<ID>.toml"]);
    has_error(&errors, &["identity/ssh", "one level"]);
    assert_eq!(errors.len(), 2, "{errors:?}");
    fs::remove_file(root.join("TW-IDN-001.toml")).unwrap();
    fs::remove_dir_all(root.join("identity/ssh")).unwrap();
    fs::create_dir(root.join("TW-IDN-001.tests")).unwrap();
    let errors = refused(root, TreeKind::Rules);
    has_error(&errors, &["TW-IDN-001.tests", "next to its rule"]);
    assert_eq!(errors.len(), 1, "{errors:?}");
}

#[test]
fn only_rule_files_docs_and_test_folders_are_expected() {
    let tree = TempDir::new().unwrap();
    let root = tree.path();
    add_rule(root, "identity", "TW-IDN-001");
    write(root, "identity/TW-IDN-002.yaml", "id: TW-IDN-002");
    write(root, "notes.txt", "");
    let errors = refused(root, TreeKind::Rules);
    has_error(&errors, &["TW-IDN-002.yaml", "not a rule file", ".toml"]);
    has_error(&errors, &["notes.txt", "not a rule file"]);
    assert_eq!(errors.len(), 2, "{errors:?}");
}

#[cfg(unix)]
#[test]
fn symlinks_are_never_followed() {
    let tree = TempDir::new().unwrap();
    let elsewhere = TempDir::new().unwrap();
    let root = tree.path();
    let outside = add_rule(elsewhere.path(), "x", "TW-IDN-001");
    fs::create_dir(root.join("identity")).unwrap();
    symlink(&outside, root.join("identity/TW-IDN-001.toml")).unwrap();
    symlink(elsewhere.path().join("x"), root.join("linked")).unwrap();
    fs::create_dir(elsewhere.path().join("t")).unwrap();
    symlink(
        elsewhere.path().join("t"),
        root.join("identity/TW-IDN-002.tests"),
    )
    .unwrap();
    let errors = refused(root, TreeKind::Rules);
    for name in ["identity/TW-IDN-001.toml", "linked", "TW-IDN-002.tests"] {
        has_error(&errors, &[name, "symbolic link"]);
    }
    assert_eq!(errors.len(), 3, "{errors:?}");
}

#[cfg(unix)]
#[test]
fn a_rule_file_must_be_a_regular_file() {
    let tree = TempDir::new().unwrap();
    fs::create_dir(tree.path().join("identity")).unwrap();
    let _socket = UnixListener::bind(tree.path().join("identity/TW-IDN-001.toml")).unwrap();
    let errors = refused(tree.path(), TreeKind::Rules);
    has_error(&errors, &["TW-IDN-001.toml", "not a regular file"]);
}

#[test]
fn at_most_1024_rule_files() {
    let tree = TempDir::new().unwrap();
    let root = tree.path();
    // Fixture IDs too, so that 1024 distinct IDs fit in two domains.
    for n in 0..MAX_RULE_FILES {
        let (domain, number) = if n < 1000 {
            ("AA", n)
        } else {
            ("BB", n - 1000)
        };
        add_rule(root, domain, &format!("TW-{domain}-{number:03}"));
    }
    assert_eq!(loaded(root, TreeKind::Fixtures).len(), MAX_RULE_FILES);
    add_rule(root, "BB", "TW-BB-999");
    let errors = refused(root, TreeKind::Fixtures);
    has_error(&errors, &["more than 1024 rule files"]);
    assert_eq!(errors.len(), 1, "{errors:?}");
}

#[test]
fn a_folder_is_read_up_to_4096_entries() {
    let tree = TempDir::new().unwrap();
    let root = tree.path();
    for n in 0..4 * MAX_RULE_FILES {
        write(root, &format!("identity/{n}.md"), "");
    }
    assert!(loaded(root, TreeKind::Rules).is_empty());
    write(root, "identity/more.md", "");
    let errors = refused(root, TreeKind::Rules);
    has_error(&errors, &["identity", "more than 4096 entries"]);
    assert_eq!(errors.len(), 1, "{errors:?}");
}

#[test]
fn a_duplicate_id_names_both_files() {
    let tree = TempDir::new().unwrap();
    let root = tree.path();
    add_rule(root, "identity", "TW-IDN-001");
    add_rule(root, "network", "TW-IDN-001");
    let errors = refused(root, TreeKind::Rules);
    has_error(
        &errors,
        &[
            "network/TW-IDN-001.toml",
            "identity/TW-IDN-001.toml",
            "TW-IDN-001",
            "unique",
        ],
    );
    assert_eq!(errors.len(), 1, "{errors:?}");
}

#[test]
fn fixture_ids_are_refused_outside_fixture_trees() {
    let tree = TempDir::new().unwrap();
    let root = tree.path();
    add_rule(root, "identity", "TW-IDN-901");
    add_rule(root, "identity", "TW-IDN-899");
    let errors = refused(root, TreeKind::Rules);
    has_error(&errors, &["TW-IDN-901.toml", "900 to 999", "fixtures"]);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(
        ids(&loaded(root, TreeKind::Fixtures)),
        ["TW-IDN-899", "TW-IDN-901"]
    );
}

#[test]
fn every_broken_file_is_reported() {
    let tree = TempDir::new().unwrap();
    let root = tree.path();
    add_rule(root, "identity", "TW-IDN-001");
    write(
        root,
        "identity/TW-IDN-002.toml",
        "format = \"tw.rule/1\"\nid = ",
    );
    write(root, "identity/TW-IDN-003.toml", &rule_text("TW-IDN-004"));
    let large = format!("{}# {}\n", rule_text("TW-EXE-001"), "x".repeat(64 * 1024));
    write(root, "execution/TW-EXE-001.toml", &large);
    let errors = refused(root, TreeKind::Rules);
    has_error(&errors, &["identity/TW-IDN-002.toml:2:"]);
    has_error(&errors, &["identity/TW-IDN-003.toml", "file name"]);
    let size = format!("the file is {} bytes, the maximum is 65536", large.len());
    has_error(&errors, &["execution/TW-EXE-001.toml", &size]);
    assert_eq!(errors.len(), 3, "{errors:?}");
}
