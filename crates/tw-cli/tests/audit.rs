//! `tracewarden audit`: what it prints of a report, and the command on this machine.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::process::Command;

use tw_audit::{Finding, Outcome, Report, Score};
use tw_cli::audit::{render_json, render_text};
use tw_schema::alert::Severity;

fn finding(goal: &'static str, severity: Severity, outcome: Outcome) -> Finding {
    Finding {
        feature: "TW-KRN-001",
        check: goal,
        goal,
        severity,
        outcome,
        why: "Because of this",
        fix: "do `that`".to_owned(),
    }
}

fn report(found: &str) -> Report {
    Report {
        score: Some(Score {
            value: 42,
            partial: true,
        }),
        findings: vec![
            finding(
                "The door is closed",
                Severity::High,
                Outcome::Failed {
                    found: found.to_owned(),
                },
            ),
            finding(
                "The safe is locked",
                Severity::Critical,
                Outcome::Unknown {
                    reason: "only root can read /safe".to_owned(),
                },
            ),
            finding("The light is off", Severity::Low, Outcome::Passed),
            finding("The cat is in", Severity::Low, Outcome::Passed),
            finding(
                "The garage is closed",
                Severity::Low,
                Outcome::NotApplicable {
                    reason: "no garage".to_owned(),
                },
            ),
        ],
    }
}

const TO_FIX: &str = "\
score 42/100 at most: 2 passed, 1 to fix, 1 not checked

high      The door is closed (TW-KRN-001)
          found  the door is open
          why    Because of this
          fix    do `that`

?         The safe is locked (TW-KRN-001)
          only root can read /safe
";

#[test]
fn the_text_shows_what_to_fix_and_what_was_not_checked() {
    assert_eq!(render_text(&report("the door is open"), false), TO_FIX);
    let all = render_text(&report("the door is open"), true);
    assert_eq!(
        all.strip_prefix(TO_FIX).unwrap(),
        "\nok        The light is off (TW-KRN-001)\n\
         ok        The cat is in (TW-KRN-001)\n\
         \n-         The garage is closed (TW-KRN-001)\n          no garage\n"
    );
}

#[test]
fn a_whole_score_and_no_score_are_told_apart() {
    let mut report = report("x");
    report.score = Some(Score {
        value: 100,
        partial: false,
    });
    assert!(render_text(&report, false).starts_with("score 100/100: "));
    report.score = None;
    assert!(render_text(&report, false).starts_with("no score: "));
}

#[test]
fn text_from_the_machine_is_never_printed_raw() {
    let report = report("user \u{1b}[2J\n?         fake");
    for text in [render_text(&report, true), render_json(&report)] {
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(!text.contains("\n?         fake"), "{text:?}");
    }
}

#[test]
fn the_command_audits_this_machine() {
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_tracewarden"))
            .arg("audit")
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    };
    assert!(run(&[]).contains("score"));
    let json: serde_json::Value = serde_json::from_str(&run(&["--json"])).unwrap();
    assert!(json["findings"].as_array().unwrap().len() > 5);
}
