//! Decoding `[sequence]`: two steps, `collect` and `raise`, every value checked when the rule is
//! loaded, with an error naming it.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::path::Path;
use std::time::Duration;

use tw_engine::{Rule, RuleError};

const FAILURE: &str = r#"match = [{ field = "target.outcome", equals = "failure" }]"#;
const SUCCESS: &str = r#"match = [{ field = "target.outcome", equals = "success" }]"#;

/// A `high` rule reading authentication events, `matches` `[[match]]` blocks of sshd, then
/// `tail` (its `[sequence]` and the rest).
fn decode(matches: usize, tail: &str) -> Result<Rule, RuleError> {
    let mut text = "format = \"tw.rule/1\"\nid = \"TW-IDN-902\"\ntitle = \"t\"\n\
                    severity = \"high\"\nattack = [\"T1110\"]\nlearn = \"ssh-bruteforce\"\n\
                    category = \"authentication\"\n"
        .to_owned();
    for _ in 0..matches {
        text.push_str("\n[[match]]\nfield = \"target.service\"\nequals = \"sshd\"\n");
    }
    text.push_str(tail);
    Rule::from_toml(Path::new("TW-IDN-902.toml"), text.as_bytes())
}

/// A sequence by source, in 10 minutes, collecting users, with `first` and `last` as the bodies
/// of its two steps and `extra` after them.
fn sequence(first: &str, last: &str, extra: &str) -> String {
    format!(
        "\n[sequence]\nby = [\"target.source_ip\"]\nwithin = \"10m\"\ncollect = [\"target.user\"]\n\
         \n[[sequence.step]]\n{first}\n\n[[sequence.step]]\n{last}\n{extra}"
    )
}

/// A `[[sequence.raise]]` block.
fn raise(same: &str, severity: &str) -> String {
    format!("\n[[sequence.raise]]\nsame = {same}\nseverity = \"{severity}\"\n")
}

fn valid(tail: &str) -> Rule {
    match decode(1, tail) {
        Ok(rule) => rule,
        Err(error) => panic!("refused: {error}\n{tail}"),
    }
}

fn refused(tail: &str, expected: &[&str]) {
    let message = match decode(1, tail) {
        Ok(_) => panic!("accepted:\n{tail}"),
        Err(error) => error.to_string(),
    };
    for part in expected {
        assert!(message.contains(part), "`{part}` not in: {message}");
    }
}

const USER: &str = r#"["target.user"]"#;

#[test]
fn a_sequence_rule_reads_its_key_window_run_and_collected_fields() {
    let first = format!("at_least = 3\n{FAILURE}");
    let rule = valid(&sequence(&first, SUCCESS, &raise(USER, "critical")));
    assert!(rule.count().is_none());
    let sequence = rule.sequence().unwrap();
    assert_eq!(sequence.by().collect::<Vec<_>>(), ["target.source_ip"]);
    assert_eq!(sequence.within(), Duration::from_secs(600));
    assert_eq!(sequence.collect().collect::<Vec<_>>(), ["target.user"]);
    assert_eq!(sequence.at_least(), 3);

    let plain = "\n[count]\nby = [\"target.source_ip\"]\nat_least = 5\nwithin = \"2m\"\n";
    assert!(valid(plain).sequence().is_none());
}

#[test]
fn a_sequence_has_exactly_two_steps() {
    let first = format!("at_least = 3\n{FAILURE}");
    let one = "\n[sequence]\nby = [\"target.source_ip\"]\nwithin = \"10m\"\n\
               \n[[sequence.step]]\nat_least = 3\n"
        .to_owned()
        + FAILURE;
    refused(&one, &["`sequence` has exactly 2 steps", "found 1"]);
    let three = sequence(
        &first,
        SUCCESS,
        &format!("\n[[sequence.step]]\n{SUCCESS}\n"),
    );
    refused(&three, &["`sequence` has exactly 2 steps", "found 3"]);
}

#[test]
fn only_the_first_step_has_at_least_1_to_100() {
    for n in [1, 100] {
        let rule = valid(&sequence(
            &format!("at_least = {n}\n{FAILURE}"),
            SUCCESS,
            "",
        ));
        assert_eq!(rule.sequence().unwrap().at_least(), n);
    }
    for n in [0, 101, -1] {
        let tail = sequence(&format!("at_least = {n}\n{FAILURE}"), SUCCESS, "");
        refused(&tail, &["`at_least` is 1 to 100", &format!("found {n}")]);
    }
    refused(
        &sequence(FAILURE, SUCCESS, ""),
        &["the first step needs `at_least`"],
    );
    let last = format!("at_least = 2\n{SUCCESS}");
    refused(
        &sequence(&format!("at_least = 3\n{FAILURE}"), &last, ""),
        &["the last step is one event", "`at_least`"],
    );
}

#[test]
fn each_step_needs_conditions_checked_like_match() {
    let first = format!("at_least = 3\n{FAILURE}");
    refused(
        &sequence(&first, "match = []", ""),
        &["step 2 needs at least one condition"],
    );
    let unknown = r#"match = [{ field = "target.nope", equals = "x" }]"#;
    refused(
        &sequence(&first, unknown, ""),
        &["step 2 match #1", "target.nope"],
    );
    let two_operators = r#"match = [{ field = "target.user", equals = "x", prefix = "y" }]"#;
    refused(
        &sequence(&format!("at_least = 3\n{two_operators}"), SUCCESS, ""),
        &["step 1 match #1", "exactly one of"],
    );
}

#[test]
fn step_conditions_count_toward_the_cap_of_32() {
    let first = format!("at_least = 3\n{FAILURE}");
    // 30 [[match]] blocks and one condition per step: 32.
    assert!(decode(30, &sequence(&first, SUCCESS, "")).is_ok());
    let message = decode(31, &sequence(&first, SUCCESS, ""))
        .unwrap_err()
        .to_string();
    assert!(
        message.contains("33 conditions, the maximum is 32"),
        "{message}"
    );
}

#[test]
fn raise_needs_collected_fields_and_a_higher_severity() {
    let first = format!("at_least = 3\n{FAILURE}");
    let with = |extra: &str| sequence(&first, SUCCESS, extra);
    assert!(
        decode(
            1,
            &with(&(raise(USER, "critical") + &raise(USER, "critical")))
        )
        .is_ok()
    );
    refused(
        &with(&raise(r#"["target.service"]"#, "critical")),
        &["`same`", "\"target.service\"", "must also be in `collect`"],
    );
    for lower in ["high", "medium"] {
        refused(
            &with(&raise(USER, lower)),
            &[
                "a `raise` severity is higher than the rule's (high)",
                &format!("found {lower}"),
            ],
        );
    }
    refused(&with(&raise("[]", "critical")), &["`same` lists 1 to 4"]);
    refused(
        &with(&raise(r#"["target.user", "target.user"]"#, "critical")),
        &["`same` names \"target.user\" twice"],
    );
    assert!(decode(1, &with(&raise(USER, "critical").repeat(4))).is_ok());
    let five = raise(USER, "critical").repeat(5);
    refused(&with(&five), &["`raise` has 1 to 4 blocks, found 5"]);
}

#[test]
fn a_sequence_without_collect_cannot_raise() {
    let tail = "\n[sequence]\nby = [\"target.source_ip\"]\nwithin = \"10m\"\n\
                \n[[sequence.step]]\nat_least = 3\n"
        .to_owned()
        + FAILURE
        + "\n\n[[sequence.step]]\n"
        + SUCCESS
        + "\n"
        + &raise(USER, "critical");
    refused(&tail, &["must also be in `collect`"]);
}

#[test]
fn by_within_and_collect_are_checked_as_in_count() {
    let first = format!("at_least = 3\n{FAILURE}");
    let tail = sequence(&first, SUCCESS, "").replace("\"10m\"", "\"25h\"");
    refused(&tail, &["`within` is 1s to 24h, found \"25h\""]);
    let tail = sequence(&first, SUCCESS, "").replace(
        "by = [\"target.source_ip\"]",
        "by = [\"process.executable\"]",
    );
    refused(&tail, &["`by`", "\"process.executable\" does not exist"]);
}

#[test]
fn a_rule_has_count_or_sequence_not_both() {
    let first = format!("at_least = 3\n{FAILURE}");
    let both = "\n[count]\nby = [\"target.source_ip\"]\nat_least = 5\nwithin = \"2m\"\n".to_owned()
        + &sequence(&first, SUCCESS, "");
    refused(&both, &["`count` or `sequence`, not both"]);
}

#[test]
fn sequence_is_strict_and_errors_point_at_the_value() {
    let first = format!("at_least = 3\n{FAILURE}");
    refused(
        &sequence(&first, SUCCESS, "").replace("within", "step_within = \"1m\"\nwithin"),
        &["unknown field `step_within`"],
    );
    refused(
        &sequence(&format!("{first}\nnote = \"x\""), SUCCESS, ""),
        &["unknown field `note`"],
    );
    let raised = raise(USER, "critical").replace("severity", "level = 1\nseverity");
    refused(
        &sequence(&first, SUCCESS, &raised),
        &["unknown field `level`"],
    );
    // The `at_least` of step 1 is on line 19 of the file.
    refused(
        &sequence(&format!("at_least = 0\n{FAILURE}"), SUCCESS, ""),
        &[":19:", "`at_least` is 1 to 100"],
    );
}
