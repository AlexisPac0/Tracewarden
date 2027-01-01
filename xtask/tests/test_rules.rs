//! `cargo xtask test-rules`: one fixture tree per failure case under `tests/fixtures/`, each
//! with its own message, and the limits on test files checked on trees built at run time.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;
use tw_engine::TreeKind;
use xtask::test_rules::{
    LEARN_HEADINGS, MAX_TEST_EVENTS, MAX_TEST_FILE_BYTES, Report, Tree, check,
};

fn fixture(case: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(case)
}

fn check_tree(root: &Path, kind: TreeKind) -> Report {
    check(&Tree {
        rules: &root.join("rules"),
        learn: &root.join("learn"),
        features: &root.join("FEATURES.md"),
        kind,
    })
}

/// Checks the fixture tree `case`, which must fail with exactly one message holding every part
/// of `expected`.
fn fails(case: &str, expected: &[&str]) {
    fails_at(&fixture(case), expected);
}

fn fails_at(root: &Path, expected: &[&str]) {
    let report = check_tree(root, TreeKind::Fixtures);
    assert_eq!(report.failures.len(), 1, "{:#?}", report.failures);
    for part in expected {
        assert!(
            report.failures[0].contains(part),
            "`{part}` not in: {}",
            report.failures[0]
        );
    }
    assert!(!report.passed());
    assert_eq!(report.summary(), "test-rules failed: 1 problem");
}

const TESTS: &str = "identity/TW-IDN-901.tests";

#[test]
fn a_rule_with_its_tests_sheet_and_catalogue_entry_passes() {
    let report = check_tree(&fixture("passing"), TreeKind::Fixtures);
    assert_eq!(report.failures, Vec::<String>::new());
    assert_eq!(report.summary(), "1 rule checked");
}

#[test]
fn an_empty_tree_passes() {
    let report = check_tree(&fixture("empty"), TreeKind::Rules);
    assert!(report.passed(), "{:#?}", report.failures);
    assert_eq!(report.summary(), "0 rules checked");
}

#[test]
fn the_repository_passes() {
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("test-rules")
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}{stderr}");
    assert!(stdout.ends_with(" checked\n"), "{stdout}");
}

#[test]
fn every_broken_rule_file_is_reported() {
    let report = check_tree(&fixture("broken-rules"), TreeKind::Fixtures);
    assert_eq!(report.failures.len(), 2, "{:#?}", report.failures);
    assert!(report.failures[0].contains("identity/TW-IDN-902.toml:2:"));
    assert!(report.failures[1].contains("network/TW-NET-901.toml"));
    assert!(report.failures[1].contains("file name"));
}

#[test]
fn fixture_ids_are_refused_in_the_real_tree() {
    let report = check_tree(&fixture("passing"), TreeKind::Rules);
    assert_eq!(report.failures.len(), 1, "{:#?}", report.failures);
    assert!(report.failures[0].contains("900 to 999"));
}

#[test]
fn a_rule_needs_a_test_folder() {
    fails(
        "no-test-folder",
        &["identity/TW-IDN-901.toml", "has no test folder", TESTS],
    );
}

#[test]
fn a_rule_needs_a_positive_file() {
    fails("no-positive", &[TESTS, "no positive-*.jsonl", "fire on"]);
}

#[test]
fn a_rule_needs_a_negative_file() {
    fails("no-negative", &[TESTS, "no negative-*.jsonl", "never fire"]);
}

#[test]
fn a_misnamed_test_file_is_reported() {
    fails(
        "unexpected-test-file",
        &["postive-typo.jsonl", "unexpected entry"],
    );
}

#[test]
fn a_positive_file_must_fire() {
    fails(
        "positive-never-fires",
        &["positive-root.jsonl", "never fired on 2 events"],
    );
}

#[test]
fn a_negative_file_must_never_fire() {
    fails(
        "negative-fires",
        &[
            "negative-other-users.jsonl:2:",
            "fired on this event (1 of 3",
        ],
    );
}

#[test]
fn test_events_are_decoded_strictly() {
    fails(
        "invalid-event",
        &[
            "negative-other-users.jsonl:1:",
            "not a valid tw.event/6",
            "extra",
        ],
    );
}

#[test]
fn test_events_are_of_version_2_or_later() {
    fails(
        "wrong-schema",
        &[
            "negative-other-users.jsonl:1:",
            "the event is \"tw.event/1\", test events are one of tw.event/2, tw.event/3, tw.event/4, tw.event/5, tw.event/6",
        ],
    );
}

#[test]
fn a_test_file_holds_events() {
    fails(
        "empty-test-file",
        &["negative-other-users.jsonl", "no events"],
    );
}

#[test]
fn a_test_file_has_no_blank_line() {
    fails(
        "blank-line",
        &["negative-other-users.jsonl:2:", "empty line"],
    );
}

#[test]
fn a_test_folder_needs_its_rule() {
    fails(
        "orphan-test-folder",
        &["TW-IDN-902.tests", "without a rule", "TW-IDN-902.toml"],
    );
}

#[test]
fn the_learning_sheet_must_exist() {
    fails(
        "missing-learn-sheet",
        &["ssh-bruteforce.md", "missing learning sheet", "TW-IDN-901"],
    );
}

#[test]
fn the_learning_sheet_has_the_five_exact_headings() {
    fails(
        "learn-sheet-headings",
        &[
            "ssh-bruteforce.md",
            "missing the headings \"## What happened\", \"## How to defend\", \
             \"## Try it in a lab\":",
        ],
    );
}

#[test]
fn the_headings_are_those_of_learn_readme() {
    let readme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../learn/README.md");
    let text = fs::read_to_string(readme).unwrap();
    let headings: Vec<&str> = text.lines().filter(|l| l.starts_with("## ")).collect();
    assert_eq!(headings, LEARN_HEADINGS);
}

#[test]
fn every_rule_is_in_the_catalogue() {
    fails(
        "not-in-features",
        &[
            "identity/TW-IDN-901.toml",
            "TW-IDN-901 is not in",
            "FEATURES.md",
        ],
    );
}

/// A copy of the passing tree, to grow a test file past a limit.
fn passing_copy() -> TempDir {
    let copy = TempDir::new().unwrap();
    let from = fixture("passing");
    for relative in [
        "rules/identity/TW-IDN-901.toml",
        "rules/identity/TW-IDN-901.tests/positive-root.jsonl",
        "rules/identity/TW-IDN-901.tests/negative-other-users.jsonl",
        "learn/ssh-bruteforce.md",
        "FEATURES.md",
    ] {
        let to = copy.path().join(relative);
        fs::create_dir_all(to.parent().unwrap()).unwrap();
        fs::copy(from.join(relative), to).unwrap();
    }
    assert!(check_tree(copy.path(), TreeKind::Fixtures).passed());
    copy
}

#[test]
fn a_test_file_is_at_most_1_mib() {
    let tree = passing_copy();
    let file = tree
        .path()
        .join("rules")
        .join(TESTS)
        .join("negative-large.jsonl");
    let event = fs::read_to_string(
        tree.path()
            .join("rules")
            .join(TESTS)
            .join("negative-other-users.jsonl"),
    )
    .unwrap();
    let line = event.lines().next().unwrap();
    let fill = |bytes: u64| {
        let mut text = String::new();
        while (text.len() + line.len() + 1) as u64 <= bytes {
            text.push_str(line);
            text.push('\n');
        }
        text
    };
    // A file of exactly 1 MiB is read and its events checked: the last line is padded with
    // spaces, which JSON allows. One byte more and it is refused.
    let events = fill(MAX_TEST_FILE_BYTES);
    let last = events.len() - 1;
    let sized = |bytes: u64| {
        let pad = " ".repeat(bytes as usize - events.len());
        format!("{}{pad}\n", &events[..last])
    };
    let text = sized(MAX_TEST_FILE_BYTES);
    assert_eq!(text.len() as u64, MAX_TEST_FILE_BYTES);
    fs::write(&file, text).unwrap();
    let report = check_tree(tree.path(), TreeKind::Fixtures);
    assert!(report.passed(), "{:#?}", report.failures);
    fs::write(&file, sized(MAX_TEST_FILE_BYTES + 1)).unwrap();
    fails_at(
        tree.path(),
        &[
            "negative-large.jsonl",
            "1048577 bytes, the maximum is 1048576",
        ],
    );
}

#[test]
fn a_test_file_holds_at_most_10_000_events() {
    let tree = passing_copy();
    let file = tree
        .path()
        .join("rules")
        .join(TESTS)
        .join("negative-many.jsonl");
    // Lines are counted before any is decoded, so cheap lines show the limit.
    fs::write(&file, "{}\n".repeat(MAX_TEST_EVENTS + 1)).unwrap();
    fails_at(
        tree.path(),
        &["negative-many.jsonl", "10001 lines", "10000 events"],
    );
    fs::write(&file, "{}\n".repeat(MAX_TEST_EVENTS)).unwrap();
    fails_at(
        tree.path(),
        &["negative-many.jsonl:1:", "not a valid tw.event/6"],
    );
}

#[test]
fn rules_sharing_a_sheet_report_it_once() {
    let tree = passing_copy();
    let rules = tree.path().join("rules/identity");
    let text = fs::read_to_string(rules.join("TW-IDN-901.toml")).unwrap();
    fs::write(
        rules.join("TW-IDN-902.toml"),
        text.replace("TW-IDN-901", "TW-IDN-902"),
    )
    .unwrap();
    fs::create_dir(rules.join("TW-IDN-902.tests")).unwrap();
    for name in ["positive-root.jsonl", "negative-other-users.jsonl"] {
        fs::copy(
            rules.join("TW-IDN-901.tests").join(name),
            rules.join("TW-IDN-902.tests").join(name),
        )
        .unwrap();
    }
    let features = tree.path().join("FEATURES.md");
    let catalogue = fs::read_to_string(&features).unwrap();
    fs::write(
        &features,
        format!("{catalogue}| TW-IDN-902 | Fixture rule |\n"),
    )
    .unwrap();
    assert!(check_tree(tree.path(), TreeKind::Fixtures).passed());
    fs::remove_file(tree.path().join("learn/ssh-bruteforce.md")).unwrap();
    fails_at(tree.path(), &["missing learning sheet", "TW-IDN-901"]);
}

#[test]
fn any_name_matching_the_globs_is_a_test_file() {
    let tree = passing_copy();
    let folder = tree.path().join("rules").join(TESTS);
    fs::rename(
        folder.join("positive-root.jsonl"),
        folder.join("positive-.jsonl"),
    )
    .unwrap();
    let report = check_tree(tree.path(), TreeKind::Fixtures);
    assert!(report.passed(), "{:#?}", report.failures);
}

#[test]
fn a_test_file_ends_in_jsonl() {
    let tree = passing_copy();
    let folder = tree.path().join("rules").join(TESTS);
    fs::rename(
        folder.join("positive-root.jsonl"),
        folder.join("positive-root.json"),
    )
    .unwrap();
    let report = check_tree(tree.path(), TreeKind::Fixtures);
    assert_eq!(report.failures.len(), 2, "{:#?}", report.failures);
    assert!(report.failures[0].contains("positive-root.json: unexpected entry"));
    assert!(report.failures[1].contains("no positive-*.jsonl"));
}

#[test]
fn a_sheet_or_catalogue_is_never_read_through_a_link() {
    let tree = passing_copy();
    let elsewhere = TempDir::new().unwrap();
    for (file, target) in [
        ("learn/ssh-bruteforce.md", "sheet.md"),
        ("FEATURES.md", "features.md"),
    ] {
        let path = tree.path().join(file);
        fs::rename(&path, elsewhere.path().join(target)).unwrap();
        std::os::unix::fs::symlink(elsewhere.path().join(target), &path).unwrap();
        fails_at(tree.path(), &[file, "not a regular file"]);
        fs::remove_file(&path).unwrap();
        fs::rename(elsewhere.path().join(target), &path).unwrap();
    }
}

#[test]
fn a_count_rule_is_fed_each_file_in_order() {
    let report = check_tree(&fixture("count-passing"), TreeKind::Fixtures);
    assert_eq!(report.failures, Vec::<String>::new());
    assert_eq!(report.summary(), "1 rule checked");
}

#[test]
fn a_count_rule_must_fire_on_its_positive_files() {
    fails(
        "count-positive-never-fires",
        &["positive-burst.jsonl", "never fired on 4 events"],
    );
}

#[test]
fn a_count_rule_must_never_fire_on_its_negative_files() {
    fails(
        "count-negative-fires",
        &["negative-four.jsonl:6:", "fired on this event (1 of 6"],
    );
}

#[test]
fn each_test_file_starts_from_an_empty_state() {
    fails(
        "count-files-are-independent",
        &["positive-one-more.jsonl", "never fired on 1 event"],
    );
}

#[test]
fn the_clock_never_steps_back_within_a_test_file() {
    // The clock is the newest event time so far. An event dated six minutes before the one
    // that came first still counts, as it would live: a clock set to each event's own time
    // would seem to step back and reset the key. And the clock moves on: a burst nine minutes
    // after the first event is not left out as ahead of it.
    let report = check_tree(&fixture("count-late-event"), TreeKind::Fixtures);
    assert_eq!(report.failures, Vec::<String>::new());
    assert_eq!(report.summary(), "1 rule checked");
}

#[test]
fn a_sequence_rule_is_checked_like_any_other() {
    let report = check_tree(&fixture("sequence-passing"), TreeKind::Fixtures);
    assert_eq!(report.failures, Vec::<String>::new());
    assert_eq!(report.summary(), "1 rule checked");
}

#[test]
fn a_rule_that_follows_others_is_checked_with_them() {
    let report = check_tree(&fixture("after-passing"), TreeKind::Fixtures);
    assert_eq!(report.failures, Vec::<String>::new());
    assert_eq!(report.summary(), "2 rules checked");
}
