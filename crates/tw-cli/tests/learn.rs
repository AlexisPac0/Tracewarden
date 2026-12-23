//! `tracewarden learn`: every sheet of the repository is in the program, and every rule leads to
//! its own.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tw_cli::learn::{self, SHEETS};
use tw_engine::{TreeKind, load_tree};

fn repository(folder: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(folder)
}

fn tracewarden(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tracewarden"))
        .args(args)
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

#[test]
fn every_sheet_of_the_repository_is_in_the_program() {
    let files: BTreeSet<String> = std::fs::read_dir(repository("learn"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| !path.ends_with("README.md"))
        .map(|path| path.file_stem().unwrap().to_str().unwrap().to_owned())
        .collect();
    let topics: Vec<&str> = SHEETS.iter().map(|sheet| sheet.topic).collect();
    assert_eq!(topics, files.iter().collect::<Vec<_>>(), "in this order");
}

#[test]
fn every_rule_and_what_tw_core_bans_lead_to_a_sheet_and_nothing_else_does() {
    let rules = load_tree(&repository("rules"), TreeKind::Rules).unwrap();
    let mut features = BTreeSet::new();
    for loaded in &rules {
        let id = loaded.rule.id().as_str();
        assert_eq!(
            learn::find(id).unwrap().topic,
            loaded.rule.learn().as_str(),
            "{id}"
        );
        features.insert(id);
    }
    // Not rules: what `tracewarden bans` shows.
    let bans = ["TW-RSP-001", "TW-RSP-002", "TW-RSP-004"];
    features.extend(bans);
    for id in bans {
        assert_eq!(learn::find(id).unwrap().topic, "bans");
    }
    // What `tracewarden verify` finds.
    features.insert("TW-FIL-002");
    let listed: BTreeSet<&str> = SHEETS.iter().flat_map(|s| s.features).copied().collect();
    assert_eq!(listed, features);
}

#[test]
fn a_sheet_is_found_by_topic_or_by_alert_whatever_the_case() {
    for name in [
        "ssh-bruteforce",
        "SSH-Bruteforce",
        "TW-IDN-002",
        "tw-idn-013",
    ] {
        let output = tracewarden(&["learn", name]);
        assert!(output.status.success(), "{name}");
        let sheet = text(&output.stdout);
        assert!(sheet.starts_with("# SSH brute force\n"), "{sheet}");
        assert!(sheet.contains("## How to defend"));
        // Not a terminal: no colour codes.
        assert!(!sheet.contains('\u{1b}'));
        assert_eq!(sheet, learn::find(name).unwrap().text);
    }
}

#[test]
fn without_a_topic_the_sheets_are_listed() {
    let output = tracewarden(&["learn"]);
    assert!(output.status.success());
    let list = text(&output.stdout);
    assert_eq!(list.lines().count(), SHEETS.len());
    assert!(
        list.contains(
            "ssh-bruteforce           SSH brute force (TW-IDN-001, TW-IDN-002, TW-IDN-013)\n"
        ),
        "{list}"
    );
}

#[test]
fn an_unknown_topic_fails_and_lists_the_others() {
    let output = tracewarden(&["learn", "\u{1b}[31mnope"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let error = text(&output.stderr);
    assert!(error.contains("no sheet about"), "{error}");
    assert!(error.contains("ssh-bruteforce"), "{error}");
    assert!(!error.contains('\u{1b}'), "{error:?}");
    // The start of a name is not a name.
    assert!(learn::find("ssh").is_err() && learn::find("").is_err());
}

#[test]
fn headings_are_bold_on_a_terminal_but_not_comments_in_code() {
    let sheet = learn::Sheet {
        topic: "t",
        features: &[],
        text: "# Title\n\ntext # no\n\n   ```sh\n# comment\n   ```\n\n## Next\n",
    };
    assert_eq!(
        learn::render(&sheet, true),
        "\u{1b}[1m# Title\u{1b}[0m\n\ntext # no\n\n   ```sh\n# comment\n   ```\n\n\
         \u{1b}[1m## Next\u{1b}[0m\n"
    );
    assert_eq!(learn::render(&sheet, false), sheet.text);
}
