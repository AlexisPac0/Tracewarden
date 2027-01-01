//! `instead_of`: a rule that is told in the place of others, as it says more of the same event (ADR 0069).

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::fs;
use std::path::Path;

use tw_engine::{Rule, RuleError, RuleState, Signal, Together, TreeKind, load_tree};
use tw_schema::Event;

const FIRST: &str = r#"format = "tw.rule/1"
id = "TW-FIL-901"
title = "t"
severity = "medium"
attack = ["T1552.004"]
learn = "stolen-secrets"
category = "file"

[[match]]
field = "target.secret"
equals = "ssh_key"

[[except]]
field = "actor.exe"
in = ["/usr/bin/ssh"]
"#;

const INSTEAD: &str = r#"format = "tw.rule/4"
id = "TW-AI-901"
title = "t"
severity = "high"
attack = ["T1552.004"]
learn = "stolen-secrets"
category = "file"
about = ["target.assistant"]
instead_of = ["TW-FIL-901"]

[[match]]
field = "target.assistant"
present = true
"#;

fn decode(id: &str, text: &str) -> Result<Rule, RuleError> {
    Rule::from_toml(Path::new(&format!("{id}.toml")), text.as_bytes())
}

fn reads(exe: &str, assistant: &str) -> Event {
    let json = format!(
        r#"{{"schema":"tw.event/6","id":"01JF7Q2X9M4K8T3V5B6N0P1R2S","time":"2027-01-01T22:51:02Z","host":"pc","source":"test","category":"file",
        "action":"open","actor":{{"pid":2,"ppid":1,"uid":1000,"exe":"{exe}"}},"target":{{"path":"/home/al/.ssh/id_rsa","secret":"ssh_key"{assistant}}},
        "container":null,"caused_by":null}}"#
    );
    Event::from_json(json.as_bytes()).unwrap()
}

const CLAUDE: &str = r#","assistant":"Claude Code""#;

#[test]
fn it_fires_where_the_other_does_and_nowhere_else() {
    let (first, instead) = (
        decode("TW-FIL-901", FIRST).unwrap(),
        decode("TW-AI-901", INSTEAD).unwrap(),
    );
    let all = [first, instead];
    let fires = |event: &Event| {
        let mut state = Together::new(&all[1], &all);
        let signals = state.observe(event, event.time);
        matches!(&*signals, [Signal::Fired(firing)] if firing.key[0].0 == "target.assistant")
    };
    assert!(fires(&reads("/usr/bin/cat", CLAUDE)));
    // The one that it is told in the place of knows who may.
    assert!(!fires(&reads("/usr/bin/ssh", CLAUDE)));
    assert!(!fires(&reads("/usr/bin/cat", "")));
    // Alone, it says nothing: it was not asked.
    let mut state = RuleState::new(all[1].clone());
    let event = reads("/usr/bin/cat", CLAUDE);
    assert!(state.observe(&event, event.time).is_empty());
    assert!(state.follows(&[all[0].id().clone()]) && !state.follows(&[all[1].id().clone()]));
}

#[test]
fn the_list_is_checked_when_the_rule_is_loaded() {
    for (from, to, expected) in [
        (
            "tw.rule/4",
            "tw.rule/3",
            "`instead_of` takes format = \"tw.rule/4\"",
        ),
        (
            r#"["TW-FIL-901"]"#,
            "[]",
            "`instead_of` has 1 to 16 IDs, found 0",
        ),
        (
            r#"["TW-FIL-901"]"#,
            r#"["TW-AI-901"]"#,
            "TW-AI-901 is this rule",
        ),
        (
            "[[match]]",
            "[after]\nrules = [\"TW-FIL-901\"]\nwithin = \"1m\"\n\n[[match]]",
            "`instead_of` is for a rule without",
        ),
    ] {
        let error = decode("TW-AI-901", &INSTEAD.replacen(from, to, 1)).unwrap_err();
        assert!(error.to_string().contains(expected), "{error}");
    }
}

#[test]
fn it_must_name_rules_that_are_there_stand_alone_and_read_the_same_events() {
    let load = |rules: &[(&str, &str)]| {
        let dir = tempfile::tempdir().unwrap();
        let domain = dir.path().join("x");
        fs::create_dir(&domain).unwrap();
        for (id, text) in rules {
            fs::write(domain.join(format!("{id}.toml")), text).unwrap();
        }
        load_tree(dir.path(), TreeKind::Fixtures).map_err(|errors| errors[0].to_string())
    };
    let second = ("TW-AI-901", INSTEAD);
    assert_eq!(load(&[("TW-FIL-901", FIRST), second]).unwrap().len(), 2);
    let other = FIRST
        .replace("category = \"file\"", "category = \"process\"")
        .replace(
            "field = \"target.secret\"\nequals = \"ssh_key\"",
            "field = \"actor.uid\"\nequals = 0",
        );
    let chained = INSTEAD
        .replace("\"TW-AI-901\"", "\"TW-AI-902\"")
        .replace("TW-FIL-901", "TW-AI-901");
    for rules in [
        vec![second],
        vec![("TW-FIL-901", other.as_str()), second],
        vec![("TW-FIL-901", FIRST), second, ("TW-AI-902", &chained)],
    ] {
        let error = load(&rules).unwrap_err();
        assert!(error.contains("`instead_of` names TW-"), "{error}");
    }
}
