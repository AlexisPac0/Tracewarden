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

use tw_cli::learn::{self, Language, SHEETS};
use tw_engine::{TreeKind, load_tree};

fn repository(folder: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(folder)
}

fn tracewarden(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tracewarden"))
        .args(args)
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env("LANG", "en_US.UTF-8")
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
        .filter(|path| path.is_file() && !path.ends_with("README.md"))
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
    // What `tracewarden pauses` shows.
    features.insert("TW-RSP-005");
    assert_eq!(learn::find("TW-RSP-005").unwrap().topic, "ransomware");
    // A thief that is stopped, and the network that is cut.
    features.insert("TW-RSP-007");
    let thieves = learn::find("TW-RSP-007").unwrap();
    assert_eq!(thieves.topic, "secrets-that-leave");
    features.insert("TW-RSP-008");
    assert_eq!(learn::find("TW-RSP-008").unwrap().topic, "network-cut");
    features.insert("TW-RSP-009");
    assert_eq!(learn::find("TW-RSP-009").unwrap().topic, "remote-control");
    features.insert("TW-RSP-010");
    let named = learn::find("TW-RSP-010").unwrap();
    assert_eq!(named.topic, "stopped-programs");
    // Whether they are stopped for real.
    features.insert("TW-RSP-013");
    assert_eq!(learn::find("TW-RSP-013").unwrap().topic, "ransomware");
    // What `tracewarden verify` finds.
    features.insert("TW-FIL-002");
    // What `tracewarden packages` finds.
    features.insert("TW-SUP-001");
    let packages = learn::find("TW-SUP-001").unwrap();
    assert_eq!(packages.topic, "malicious-packages");
    // What only `tracewarden hunt` finds.
    let hunted = [
        "TW-AUD-005",
        "TW-EXE-006",
        "TW-EXE-007",
        "TW-IDN-005",
        "TW-KRN-002",
        "TW-KRN-006",
        "TW-KRN-007",
        "TW-NET-023",
        "TW-SUP-003",
    ];
    features.extend(hunted);
    for id in hunted {
        let on_windows = cfg!(windows) && ["TW-AUD-005", "TW-EXE-007"].contains(&id);
        let topic = if on_windows {
            "windows-already-inside"
        } else {
            "already-inside"
        };
        assert_eq!(learn::find(id).unwrap().topic, topic, "{id}");
    }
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
        assert_eq!(sheet, learn::find(name).unwrap().english);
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
            "ssh-bruteforce             SSH brute force (TW-IDN-001, TW-IDN-002, TW-IDN-013)\n"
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
        french: "",
        english: "# Title\n\ntext # no\n\n   ```sh\n# comment\n   ```\n\n## Next\n",
    };
    assert_eq!(
        learn::render(&sheet, Language::English, true),
        "\u{1b}[1m# Title\u{1b}[0m\n\ntext # no\n\n   ```sh\n# comment\n   ```\n\n\
         \u{1b}[1m## Next\u{1b}[0m\n"
    );
    assert_eq!(
        learn::render(&sheet, Language::English, false),
        sheet.english
    );
}

/// What must be the same in both languages: how it is built, what is typed, where links go.
fn skeleton(sheet: &str) -> Vec<String> {
    let mut in_code = false;
    let mut found = Vec::new();
    for line in sheet.lines() {
        let line = line.trim();
        if line.starts_with("```") {
            in_code = !in_code;
            found.push(line.to_owned());
        } else if in_code {
            // The comments are translated.
            let code = line.split(" # ").next().unwrap_or(line);
            let code = code.split("  # ").next().unwrap_or(code);
            found.push(code.trim_end().to_owned());
        } else if line.starts_with('#') {
            found.push(line.split(' ').next().unwrap_or(line).to_owned());
        } else if line.starts_with('|') {
            found.push(format!("row of {}", line.split(" | ").count()));
        }
        if !in_code {
            let links = line
                .split("](")
                .skip(1)
                .filter_map(|rest| rest.split(')').next())
                // The French sheets are one folder deeper.
                .map(|link| link.trim_start_matches("../"));
            found.extend(links.map(str::to_owned));
        }
    }
    found
}

/// What is written as code in the sentences, wherever the lines are cut.
fn in_sentences(sheet: &str) -> BTreeSet<String> {
    let mut in_code = false;
    let mut words = Vec::new();
    for line in sheet.lines() {
        if line.trim().starts_with("```") {
            in_code = !in_code;
        } else if !in_code {
            words.extend(line.split_ascii_whitespace());
        }
    }
    let text = words.join(" ");
    let code = text.split('`').skip(1).step_by(2);
    code.map(str::to_owned).collect()
}

#[test]
fn both_languages_say_the_same_commands_and_the_same_links() {
    for sheet in SHEETS {
        let (english, french) = (skeleton(sheet.english), skeleton(sheet.french));
        for (one, other) in english.iter().zip(&french) {
            assert_eq!(one, other, "{}", sheet.topic);
        }
        assert_eq!(english.len(), french.len(), "{}", sheet.topic);
        for feature in sheet.features {
            assert_eq!(
                sheet.english.contains(feature),
                sheet.french.contains(feature),
                "{feature} in {}",
                sheet.topic
            );
        }
        assert_eq!(
            in_sentences(sheet.english),
            in_sentences(sheet.french),
            "{}",
            sheet.topic
        );
    }
}

#[test]
fn every_french_sheet_has_the_five_sections() {
    for sheet in SHEETS {
        let headings: Vec<&str> = sheet
            .french
            .lines()
            .filter(|l| l.starts_with("## "))
            .collect();
        assert_eq!(
            headings,
            [
                "## Ce qui s'est passé",
                "## Comment marche l'attaque",
                "## Comment se défendre",
                "## Essayer chez soi",
                "## Pour aller plus loin"
            ],
            "{}",
            sheet.topic
        );
    }
}

#[test]
fn a_sheet_is_in_the_language_of_the_session_or_the_one_asked() {
    let session = |values: &'static [(&str, &str)]| {
        Language::of_variables(|name| {
            let found = values.iter().find(|(key, _)| *key == name);
            found.map(|(_, value)| (*value).to_owned())
        })
    };
    let (french, english) = (Some(Language::French), Some(Language::English));
    assert_eq!(session(&[]), None);
    assert_eq!(session(&[("LANG", "fr_FR.UTF-8")]), french);
    assert_eq!(session(&[("LANG", "fy_NL.UTF-8")]), english);
    assert_eq!(session(&[("LC_ALL", ""), ("LANG", "fr")]), french);
    assert_eq!(
        session(&[("LC_ALL", "C.UTF-8"), ("LANG", "fr_FR")]),
        english
    );

    let french = tracewarden(&["learn", "--lang", "fr", "open-ports"]);
    assert!(text(&french.stdout).starts_with("# Ports ouverts\n"));
    let list = tracewarden(&["learn", "--lang", "fr"]);
    assert!(text(&list.stdout).contains("Clés SSH (TW-IDN-004"));
}
