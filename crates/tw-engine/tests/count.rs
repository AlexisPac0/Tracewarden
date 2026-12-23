//! Decoding `[count]`: every value checked when the rule is loaded, with an error naming it.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::path::Path;
use std::time::Duration;

use tw_engine::{Rule, RuleError};

/// A rule reading authentication events, with `count` as its `[count]` table.
fn rule(count: &str) -> Result<Rule, RuleError> {
    let text = format!(
        "format = \"tw.rule/1\"\nid = \"TW-IDN-901\"\ntitle = \"t\"\nseverity = \"low\"\n\
         attack = [\"T1110\"]\nlearn = \"ssh-bruteforce\"\ncategory = \"authentication\"\n\
         \n[[match]]\nfield = \"target.outcome\"\nequals = \"failure\"\n\n[count]\n{count}\n"
    );
    Rule::from_toml(Path::new("TW-IDN-901.toml"), text.as_bytes())
}

/// A `[count]` table with `by`, `at_least` and `within` set, and `extra` lines after them.
fn count(by: &str, at_least: &str, within: &str, extra: &str) -> String {
    format!("by = {by}\nat_least = {at_least}\nwithin = {within}\n{extra}")
}

fn valid(by: &str, at_least: &str, within: &str, extra: &str) -> Rule {
    match rule(&count(by, at_least, within, extra)) {
        Ok(rule) => rule,
        Err(error) => panic!("refused: {error}"),
    }
}

fn refused(by: &str, at_least: &str, within: &str, extra: &str, expected: &[&str]) {
    let message = match rule(&count(by, at_least, within, extra)) {
        Ok(_) => panic!("accepted by = {by}, at_least = {at_least}, within = {within} {extra}"),
        Err(error) => error.to_string(),
    };
    for part in expected {
        assert!(message.contains(part), "`{part}` not in: {message}");
    }
}

const IP: &str = r#"["target.source_ip"]"#;

#[test]
fn a_count_rule_reads_its_key_threshold_window_and_collected_fields() {
    let rule = valid(IP, "5", "\"2m\"", "collect = [\"target.user\"]");
    let count = rule.count().unwrap();
    assert_eq!(count.by().collect::<Vec<_>>(), ["target.source_ip"]);
    assert_eq!(count.at_least(), 5);
    assert_eq!(count.within(), Duration::from_secs(120));
    assert_eq!(count.collect().collect::<Vec<_>>(), ["target.user"]);

    let rule = valid(r#"["target.user", "target.service"]"#, "3", "\"5m\"", "");
    let count = rule.count().unwrap();
    assert_eq!(
        count.by().collect::<Vec<_>>(),
        ["target.user", "target.service"]
    );
    assert_eq!(count.collect().count(), 0);
}

#[test]
fn a_rule_without_count_has_none_and_an_empty_count_is_refused() {
    let text = rule("").unwrap_err().to_string();
    assert!(text.contains("missing field `by`"), "{text}");
    let plain = "format = \"tw.rule/1\"\nid = \"TW-IDN-901\"\ntitle = \"t\"\n\
                 severity = \"low\"\nattack = [\"T1110\"]\nlearn = \"ssh-bruteforce\"\n\
                 category = \"authentication\"\n\n[[match]]\nfield = \"target.outcome\"\n\
                 equals = \"failure\"\n";
    let rule = Rule::from_toml(Path::new("TW-IDN-901.toml"), plain.as_bytes()).unwrap();
    assert!(rule.count().is_none());
}

#[test]
fn within_is_seconds_minutes_or_hours_up_to_a_day() {
    for (within, seconds) in [
        ("1s", 1),
        ("90s", 90),
        ("2m", 120),
        ("24h", 86_400),
        ("1440m", 86_400),
        ("86400s", 86_400),
    ] {
        let rule = valid(IP, "5", &format!("\"{within}\""), "");
        assert_eq!(
            rule.count().unwrap().within(),
            Duration::from_secs(seconds),
            "{within}"
        );
    }
    for within in ["0s", "25h", "86401s", "99999999999999999999h"] {
        refused(
            IP,
            "5",
            &format!("\"{within}\""),
            "",
            &["`within`", "1s to 24h"],
        );
    }
    for within in [
        "2", "2d", "1.5h", " 2m", "+2m", "-2m", "m", "2 m", "2M", "", "2é", "é",
    ] {
        refused(
            IP,
            "5",
            &format!("\"{within}\""),
            "",
            &["`within`", "<n>s, <n>m or <n>h"],
        );
    }
    refused(IP, "5", "120", "", &[":16:", "expected a string"]);
}

#[test]
fn at_least_is_2_to_100() {
    assert_eq!(valid(IP, "2", "\"2m\"", "").count().unwrap().at_least(), 2);
    assert_eq!(
        valid(IP, "100", "\"2m\"", "").count().unwrap().at_least(),
        100
    );
    for at_least in ["1", "0", "-5", "101", "4294967297"] {
        refused(IP, at_least, "\"2m\"", "", &["`at_least`", "2 to 100"]);
    }
    refused(IP, "\"5\"", "\"2m\"", "", &[":15:", "expected i64"]);
}

#[test]
fn by_names_1_to_4_distinct_fields_of_the_category() {
    let four = r#"["source", "action", "host", "target.user"]"#;
    let rule = valid(four, "5", "\"2m\"", &format!("collect = {four}"));
    assert_eq!(rule.count().unwrap().by().count(), 4);
    assert_eq!(rule.count().unwrap().collect().count(), 4);
    refused("[]", "5", "\"2m\"", "", &["`by`", "1 to 4"]);
    refused(
        r#"["source", "action", "host", "target.user", "target.service"]"#,
        "5",
        "\"2m\"",
        "",
        &["`by`", "1 to 4"],
    );
    refused(
        r#"["target.source_ip", "target.source_ip"]"#,
        "5",
        "\"2m\"",
        "",
        &["`by`", "\"target.source_ip\"", "twice"],
    );
    refused(
        r#"["target.ip"]"#,
        "5",
        "\"2m\"",
        "",
        &[
            "`by`",
            "\"target.ip\"",
            "does not exist",
            "target.source_ip",
        ],
    );
    refused(
        r#"["target.exe"]"#,
        "5",
        "\"2m\"",
        "",
        &["`by`", "authentication events do not have"],
    );
}

#[test]
fn collect_names_1_to_4_distinct_fields_of_the_category() {
    refused(IP, "5", "\"2m\"", "collect = []", &["`collect`", "1 to 4"]);
    refused(
        IP,
        "5",
        "\"2m\"",
        r#"collect = ["target.user", "target.user"]"#,
        &["`collect`", "twice"],
    );
    refused(
        IP,
        "5",
        "\"2m\"",
        r#"collect = ["target.usr"]"#,
        &["`collect`", "does not exist"],
    );
    refused(
        IP,
        "5",
        "\"2m\"",
        r#"collect = ["source", "action", "host", "target.user", "target.method"]"#,
        &["`collect`", "1 to 4"],
    );
}

#[test]
fn count_is_strict_and_errors_point_at_the_value() {
    let message = rule(&count(IP, "5", "\"2m\"", "every = 3"))
        .unwrap_err()
        .to_string();
    assert!(message.contains("unknown field `every`"), "{message}");
    for missing in ["by", "at_least", "within"] {
        let text = count(IP, "5", "\"2m\"", "")
            .lines()
            .filter(|line| !line.starts_with(missing))
            .collect::<Vec<_>>()
            .join("\n");
        let message = rule(&text).unwrap_err().to_string();
        assert!(message.contains(&format!("`{missing}`")), "{message}");
    }
    // [count] is on line 13, so `within` is on line 16.
    let message = rule(&count(IP, "5", "\"2d\"", "")).unwrap_err().to_string();
    assert!(message.starts_with("TW-IDN-901.toml:16:"), "{message}");
    assert!(message.contains("TW-IDN-901: "), "{message}");
}

#[test]
fn distinct_names_one_field_that_is_not_in_the_key() {
    let rule = valid(IP, "3", "\"2m\"", "distinct = \"target.user\"");
    assert_eq!(rule.count().unwrap().distinct(), Some("target.user"));
    assert_eq!(
        valid(IP, "3", "\"2m\"", "").count().unwrap().distinct(),
        None
    );
    for (field, why) in [
        ("target.usr", "does not exist"),
        ("target.path", "do not have"),
        ("target.source_ip", "it is in `by`"),
    ] {
        let extra = format!("distinct = \"{field}\"");
        refused(IP, "3", "\"2m\"", &extra, &["`distinct`", field, why]);
    }
    // One field, not a list.
    refused(
        IP,
        "3",
        "\"2m\"",
        "distinct = [\"target.user\"]",
        &["string"],
    );
}
