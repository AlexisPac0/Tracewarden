//! Decoding `tw.rule/1` files: strict, bounded, and errors that say where and why.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::path::{Path, PathBuf};

use tw_engine::{MAX_RULE_FILE_BYTES, Rule, RuleError, Severity};
use tw_schema::Category;

const FILE: &str = "rules/identity/TW-IDN-901.toml";

/// A valid rule: every test below breaks one thing in it.
const BASE: &str = r#"format = "tw.rule/1"
id = "TW-IDN-901"
title = "Failed login as root"
severity = "medium"
attack = ["T1110.001"]
learn = "ssh-bruteforce"
category = "authentication"

[[match]]
field = "target.outcome"
equals = "failure"
"#;

fn decode(text: &str) -> Result<Rule, RuleError> {
    Rule::from_toml(Path::new(FILE), text.as_bytes())
}

fn error(text: &str) -> String {
    match decode(text) {
        Ok(rule) => panic!("expected an error, decoded {}", rule.id()),
        Err(error) => error.to_string(),
    }
}

/// Replaces the one line of `BASE` that starts with `key =`.
fn with(key: &str, line: &str) -> String {
    let prefix = format!("{key} =");
    assert!(
        BASE.lines().any(|l| l.starts_with(&prefix)),
        "no `{key}` in BASE"
    );
    BASE.lines()
        .map(|l| if l.starts_with(&prefix) { line } else { l })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Removes the one line of `BASE` that starts with `key =`.
fn without(key: &str) -> String {
    let prefix = format!("{key} =");
    BASE.lines()
        .filter(|l| !l.starts_with(&prefix))
        .collect::<Vec<_>>()
        .join("\n")
}

fn assert_error(text: &str, expected: &[&str]) {
    let message = error(text);
    for part in expected {
        assert!(message.contains(part), "`{part}` not in: {message}");
    }
}

#[test]
fn the_fixture_decodes() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rules/identity");
    let path = path.join("TW-IDN-901.toml");
    let rule = Rule::from_toml(&path, &std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(rule.id().as_str(), "TW-IDN-901");
    assert!(rule.id().is_fixture());
    assert_eq!(rule.title(), "Failed login as root from a remote host");
    assert_eq!(rule.description(), None);
    assert_eq!(rule.severity(), Severity::Medium);
    let attack: Vec<&str> = rule.attack().iter().map(|t| t.as_str()).collect();
    assert_eq!(attack, ["T1110.001"]);
    assert_eq!(rule.learn().as_str(), "ssh-bruteforce");
    assert_eq!(rule.category(), Category::Authentication);
}

#[test]
fn ids_below_900_are_not_fixtures() {
    let text = BASE.replace("TW-IDN-901", "TW-IDN-001");
    let rule = Rule::from_toml(Path::new("TW-IDN-001.toml"), text.as_bytes()).unwrap();
    assert!(!rule.id().is_fixture());
}

#[test]
fn the_format_must_be_one_that_is_known() {
    assert_error(&without("format"), &[FILE, "missing `format`", "tw.rule/1"]);
    assert_error(
        &with("format", r#"format = "tw.rule/5""#),
        &["\"tw.rule/5\"", "tw.rule/1", "tw.rule/4"],
    );
    assert_error(&with("format", "format = 1"), &["`format`"]);
}

#[test]
fn values_quoted_in_errors_are_escaped() {
    let message = error(&with("format", r#"format = "x\u001b[31m\u202e""#));
    assert!(!message.contains('\u{1b}') && !message.contains('\u{202e}'));
    assert!(message.contains(r"\u{1b}[31m\u{202e}"), "{message}");
    let message = error(&with("id", r#"id = "\u001b]0;pwned\u0007""#));
    assert!(!message.chars().any(char::is_control), "{message}");
}

#[test]
fn errors_name_the_file_and_the_line() {
    let text = BASE.replace("id =", "colour = \"red\"\nid =");
    assert_error(&text, &[&format!("{FILE}:2:1:"), "colour"]);
}

#[test]
fn unknown_keys_are_refused_everywhere() {
    assert_error(&format!("colour = 1\n{BASE}"), &["colour"]);
    assert_error(
        &format!("{BASE}\n[[match]]\nfield = \"target.user\"\nequal = \"root\"\n"),
        &["equal"],
    );
    assert_error(
        &format!("{BASE}\n[[except]]\nfield = \"target.user\"\nequals = \"root\"\nnot = true\n"),
        &["not"],
    );
}

#[test]
fn duplicate_keys_are_refused() {
    let text = BASE.replace("title =", "severity = \"high\"\ntitle =");
    assert_error(&text, &["duplicate key"]);
}

#[test]
fn every_required_key_is_required() {
    for key in ["id", "title", "severity", "attack", "learn", "category"] {
        assert_error(&without(key), &[&format!("`{key}`")]);
    }
    let no_match = BASE.split("[[match]]").next().unwrap();
    assert_error(no_match, &["`match`"]);
    let empty_match = format!("{no_match}match = []\n");
    assert_error(&empty_match, &["at least one [[match]]"]);
}

#[test]
fn an_id_is_tw_domain_number_and_names_the_file() {
    for bad in [
        "tw-idn-001",
        "TW-IDN-1",
        "TW-IDN-0001",
        "TW-I-001",
        "TW-IDENTI-001",
        "XX-IDN-001",
    ] {
        assert_error(
            &with("id", &format!("id = \"{bad}\"")),
            &["`id` must look like", bad],
        );
    }
    assert_error(
        &with("id", r#"id = "TW-IDN-902""#),
        &["TW-IDN-902", "file name", "TW-IDN-902.toml"],
    );
}

#[test]
fn severity_is_one_of_five_levels() {
    for (word, level) in [
        ("info", Severity::Info),
        ("low", Severity::Low),
        ("medium", Severity::Medium),
        ("high", Severity::High),
        ("critical", Severity::Critical),
    ] {
        let rule = decode(&with("severity", &format!("severity = \"{word}\""))).unwrap();
        assert_eq!(rule.severity(), level);
        assert_eq!(rule.severity().as_str(), word);
    }
    assert_error(&with("severity", r#"severity = "urgent""#), &["urgent"]);
    assert!(Severity::Info < Severity::Low && Severity::High < Severity::Critical);
}

#[test]
fn attack_holds_one_to_eight_technique_ids() {
    for good in [r#"["T1110"]"#, r#"["T1110", "T1110.001", "T1021.004"]"#] {
        decode(&with("attack", &format!("attack = {good}"))).unwrap();
    }
    for bad in ["T110", "T1110.1", "T1110.0001", "t1110", "T1110.", "TA0006"] {
        assert_error(
            &with("attack", &format!("attack = [\"{bad}\"]")),
            &["`attack`", bad],
        );
    }
    assert_error(
        &with("attack", "attack = []"),
        &["`attack`", "at least one"],
    );
    let nine = ["\"T1110\""; 9].join(", ");
    assert_error(
        &with("attack", &format!("attack = [{nine}]")),
        &["`attack`", "8"],
    );
}

#[test]
fn learn_is_a_topic_name_never_a_path() {
    for bad in [
        "../../etc/shadow",
        "ssh/bruteforce",
        "Ssh",
        "ssh_bruteforce",
        "",
    ] {
        assert_error(&with("learn", &format!("learn = \"{bad}\"")), &["`learn`"]);
    }
    let long = "a".repeat(65);
    assert_error(
        &with("learn", &format!("learn = \"{long}\"")),
        &["`learn`", "64"],
    );
    decode(&with("learn", &format!("learn = \"{}\"", "a".repeat(64)))).unwrap();
}

#[test]
fn a_title_is_one_short_line() {
    decode(&with("title", &format!("title = \"{}\"", "é".repeat(60)))).unwrap();
    for bad in [
        String::new(),
        "a".repeat(121),
        r"two\nlines".to_owned(),
        r"tab\there".to_owned(),
        r"flipped \u202e text".to_owned(),
    ] {
        assert_error(&with("title", &format!("title = \"{bad}\"")), &["`title`"]);
    }
}

#[test]
fn a_description_is_optional_and_may_span_lines() {
    let text = BASE.replace(
        "category =",
        "description = \"\"\"\nFirst line.\nSecond line.\"\"\"\ncategory =",
    );
    let rule = decode(&text).unwrap();
    assert_eq!(rule.description(), Some("First line.\nSecond line."));
    let long = BASE.replace(
        "category =",
        &format!("description = \"{}\"\ncategory =", "a".repeat(4097)),
    );
    assert_error(&long, &["`description`", "4096"]);
    let escape = BASE.replace("category =", "description = \"a\\u001bb\"\ncategory =");
    assert_error(&escape, &["`description`"]);
}

#[test]
fn a_rule_reads_one_category_and_never_log_records() {
    for (word, category) in [
        ("process", Category::Process),
        ("file", Category::File),
        ("authentication", Category::Authentication),
        ("file_change", Category::FileChange),
        ("web_request", Category::WebRequest),
        ("device", Category::Device),
        ("port", Category::Port),
        ("control", Category::Control),
        ("connection", Category::Connection),
        ("system", Category::System),
    ] {
        let text = with("category", &format!("category = \"{word}\""));
        let text = text
            .replace("target.outcome", "action")
            .replace("\"failure\"", "\"x\"");
        assert_eq!(decode(&text).unwrap().category(), category);
    }
    assert_error(
        &with("category", r#"category = "log""#),
        &["`log`", "ADR 0011"],
    );
    assert_error(&with("category", r#"category = "network""#), &["network"]);
}

#[test]
fn an_oversized_file_is_refused_before_parsing() {
    let mut text = BASE.to_owned();
    text.push('#');
    text.push_str(&"x".repeat(MAX_RULE_FILE_BYTES - text.len()));
    assert_eq!(text.len(), MAX_RULE_FILE_BYTES);
    decode(&text).unwrap();
    // Past the limit, even invalid TOML is refused for its size, not its syntax.
    let big = format!("{text}\n[");
    assert_error(&big, &["65538 bytes", "65536"]);
}

#[test]
fn a_file_that_is_not_utf8_is_refused() {
    let mut bytes = BASE.as_bytes().to_vec();
    bytes.extend_from_slice(b"# \xff\n");
    let error = Rule::from_toml(Path::new(FILE), &bytes).unwrap_err();
    assert!(error.to_string().contains("UTF-8"), "{error}");
}

#[test]
fn deep_nesting_is_an_error_not_a_crash() {
    for (open, close) in [("[", "]"), ("{a=", "}")] {
        let nested = format!("{}1{}", open.repeat(12_000), close.repeat(12_000));
        error(&format!("x = {nested}\n{BASE}"));
    }
}

#[test]
fn every_condition_has_exactly_one_operator() {
    let none = format!("{BASE}\n[[match]]\nfield = \"target.user\"\n");
    assert_error(&none, &["match #2", "target.user", "exactly one"]);
    let two =
        format!("{BASE}\n[[except]]\nfield = \"target.user\"\nequals = \"a\"\nprefix = \"b\"\n");
    assert_error(&two, &["except #1", "exactly one"]);
}

#[test]
fn conditions_and_lists_are_bounded() {
    let condition = "\n[[match]]\nfield = \"target.user\"\nequals = \"root\"\n";
    let mut text = BASE.to_owned();
    for _ in 1..32 {
        text.push_str(condition);
    }
    decode(&text).unwrap();
    text.push_str(condition);
    assert_error(&text, &["33 conditions", "32"]);

    for (operator, field, item) in [
        ("in", "target.user", "\"a\""),
        ("cidr", "target.source_ip", "\"10.0.0.0/8\""),
    ] {
        let list = |n: usize| {
            let items = vec![item; n].join(",");
            format!("{BASE}\n[[match]]\nfield = \"{field}\"\n{operator} = [{items}]\n")
        };
        assert_error(&list(0), &["match #2", "empty"]);
        decode(&list(1024)).unwrap();
        assert_error(&list(1025), &["match #2", "1025", "1024"]);
    }
}
