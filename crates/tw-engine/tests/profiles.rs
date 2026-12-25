//! The profiles that come with Tracewarden, and how a severity is chosen (ADR 0043).

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::path::Path;

use tw_engine::profile::{Applied, Changed, OwnSeverities, Profile, ProfileName, apply, chosen_in};
use tw_engine::{LoadedRule, Severity, TreeKind, load_tree};

/// The rules that ship.
fn rules() -> Vec<LoadedRule> {
    let tree = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    load_tree(&tree, TreeKind::Rules).unwrap()
}

fn severity(rules: &[LoadedRule], id: &str) -> Severity {
    let found = rules.iter().find(|loaded| loaded.rule.id().as_str() == id);
    found.unwrap().rule.severity()
}

/// `[severity]`, as in the configuration.
fn own(text: &str) -> OwnSeverities {
    toml::from_str(text).unwrap()
}

#[test]
fn each_change_of_a_profile_is_about_a_rule_that_ships_and_changes_something() {
    let rules = rules();
    for name in ProfileName::ALL {
        let profile = name.profile().unwrap();
        for change in &profile.changes {
            let found = rules.iter().find(|loaded| *loaded.rule.id() == change.rule);
            let rule = &found
                .unwrap_or_else(|| panic!("{name}: no {}", change.rule))
                .rule;
            assert_ne!(rule.severity(), change.severity, "{name}: {}", change.rule);
            // What says that an attack worked rings everywhere.
            assert_ne!(
                rule.severity(),
                Severity::Critical,
                "{name}: {}",
                change.rule
            );
            // `info` would not even be worth a look.
            assert!(change.severity >= Severity::Low, "{name}: {}", change.rule);
        }
    }
    assert_eq!(ProfileName::Pc.profile().unwrap().changes, []);
}

#[test]
fn what_steals_or_destroys_is_as_serious_in_a_lab_as_on_a_pc() {
    let lab = ProfileName::Lab.profile().unwrap();
    for change in lab.changes {
        let id = change.rule.as_str();
        assert!(!id.starts_with("TW-FIL-"), "{id}");
        for kept in [
            "TW-IDN-003",
            "TW-IDN-004",
            "TW-IDN-015",
            "TW-WIN-001",
            "TW-WIN-002",
        ] {
            assert_ne!(id, kept);
        }
    }
}

#[test]
fn the_owner_comes_before_the_profile_and_the_profile_before_the_file() {
    let mut rules = rules();
    let written = severity(&rules, "TW-PHY-006");
    let server = ProfileName::Server.profile().unwrap();
    let chosen = own(
        "TW-NET-002 = \"info\"\nTW-FIL-007 = \"low\"\nTW-NET-018 = \"medium\"\nTW-NET-900 = \"low\"",
    );
    let applied = apply(&mut rules, &server, &chosen);

    assert_eq!(severity(&rules, "TW-NET-002"), Severity::Info);
    assert_eq!(severity(&rules, "TW-FIL-007"), Severity::Low);
    assert_eq!(severity(&rules, "TW-IDN-001"), Severity::Low);
    assert_eq!(severity(&rules, "TW-PHY-006"), written);
    let changed = |id: &str| applied.changed.iter().find(|one| one.rule.as_str() == id);
    let net = changed("TW-NET-002").unwrap();
    assert_eq!(
        (net.from, net.to, net.is_own),
        (Severity::Medium, Severity::Info, true)
    );
    assert!(!changed("TW-IDN-001").unwrap().is_own);
    // The owner went back to what the file says: nothing changed.
    assert_eq!(changed("TW-NET-018"), None);
    assert_eq!(applied.unknown.len(), 1);
    assert_eq!(applied.unknown[0].as_str(), "TW-NET-900");

    // What the file says is still known.
    let loaded = rules
        .iter()
        .find(|loaded| loaded.rule.id().as_str() == "TW-NET-002");
    assert_eq!(loaded.unwrap().rule.written_severity(), Severity::Medium);
}

#[test]
fn a_pc_changes_nothing() {
    let mut rules = rules();
    let pc = ProfileName::default().profile().unwrap();
    assert_eq!(
        apply(&mut rules, &pc, &OwnSeverities::new()),
        Applied::default()
    );
    let none: Vec<Changed> = Vec::new();
    assert_eq!(Applied::default().changed, none);
}

#[test]
fn a_profile_that_says_more_than_severities_is_refused() {
    let head = "format = \"tw.profile/1\"\nname = \"lab\"\ntitle = \"t\"\nabout = \"a\"\n";
    let change = "[[change]]\nrule = \"TW-NET-002\"\nseverity = \"low\"\nwhy = \"w\"\n";
    assert!(Profile::from_toml(&format!("{head}{change}")).is_ok());
    for (text, says) in [
        (format!("{head}allow = [\"/tmp\"]\n"), "allow"),
        (format!("{head}{change}enabled = false\n"), "enabled"),
        (format!("{head}{}", change.replace("low", "off")), "off"),
        (format!("{head}{change}{change}"), "twice"),
        (
            format!("{head}{}", change.replace("TW-NET-002", "x")),
            "TW-IDN-001",
        ),
        (
            format!("{head}{}", change.replace("\"w\"", "\"\\u001b[2J\"")),
            "why",
        ),
        (format!("{head}{}", change.replace("\"w\"", "\"\"")), "why"),
        (head.replace("profile/1", "profile/2"), "tw.profile/2"),
        (head.replace("lab", "phone"), "phone"),
        ("x".to_owned(), ""),
    ] {
        let error = Profile::from_toml(&text).unwrap_err();
        assert!(error.contains(says), "{text}: {error}");
        assert!(!error.contains('\u{1b}'), "{error:?}");
    }
}

#[test]
fn a_profile_is_chosen_without_touching_the_rest_of_the_configuration() {
    let to_lab = |text: &str| chosen_in(text, ProfileName::Lab);
    for (before, after) in [
        ("", "profile = \"lab\"\n"),
        (
            "# mine\n[bans]\nmode = \"off\"\n",
            "profile = \"lab\"\n\n# mine\n[bans]\nmode = \"off\"\n",
        ),
        (
            "# mine\n  profile= \"server\" # old\n\n[bans]\n",
            "# mine\nprofile = \"lab\"\n\n[bans]\n",
        ),
        ("profile = 'pc'", "profile = \"lab\"\n"),
        // Of another section, or of a comment.
        (
            "[severity]\n# profile = \"x\"\nTW-NET-002 = \"low\"",
            "profile = \"lab\"\n\n[severity]\n# profile = \"x\"\nTW-NET-002 = \"low\"",
        ),
        ("[a]\r\nb = 1\r\n", "profile = \"lab\"\n\n[a]\r\nb = 1\r\n"),
    ] {
        let found = to_lab(before).unwrap();
        assert_eq!(found, after);
        assert_eq!(to_lab(&found).unwrap(), after);
    }
    assert!(to_lab("[bans\n").is_err());
    assert!(to_lab("\"profile\" = \"pc\"\n").is_err());
}
