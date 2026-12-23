//! `about`: what an alert on a single event names.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::path::Path;

use tw_engine::{KeyValue, Rule, RuleError, RuleState, Signal};
use tw_schema::{
    Action, Body, Change, Event, EventId, FileChange, FileKind, FileMode, FilePath, FileState,
    Hostname, Source, Timestamp,
};

/// A rule on file changes under /etc, with `extra` before its tables.
fn decode(extra: &str, tables: &str) -> Result<Rule, RuleError> {
    let text = format!(
        "format = \"tw.rule/1\"\nid = \"TW-FIL-901\"\ntitle = \"t\"\nseverity = \"low\"\n\
         attack = [\"T1098\"]\nlearn = \"files\"\ncategory = \"file_change\"\n{extra}\n\
         [[match]]\nfield = \"target.path\"\nprefix = \"/etc/\"\n{tables}"
    );
    Rule::from_toml(Path::new("TW-FIL-901.toml"), text.as_bytes())
}

fn created(path: &str) -> Event {
    let after = FileState {
        kind: FileKind::File,
        sha256: None,
        size: 0,
        mode: FileMode::new(0o644),
        uid: 0,
        gid: 0,
    };
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("h").unwrap(),
        source: Source::new("scan.files").unwrap(),
        action: Action::new("create").unwrap(),
        body: Body::FileChange(FileChange {
            path: FilePath::new(path).unwrap(),
            change: Change::Created { after },
        }),
        container: None,
        caused_by: None,
    }
}

fn key(rule: Rule, event: &Event) -> Vec<(&'static str, KeyValue)> {
    match RuleState::new(rule)
        .observe(event, Timestamp::now())
        .as_slice()
    {
        [Signal::Fired(firing)] => firing.key.clone(),
        other => panic!("not one firing: {other:?}"),
    }
}

#[test]
fn an_alert_on_one_event_names_what_the_rule_says() {
    let text = |value: &str| KeyValue::Bytes(value.as_bytes().to_vec());
    let rule = decode("about = [\"target.path\", \"action\"]", "").unwrap();
    assert_eq!(
        key(rule, &created("/etc/cron.d/x")),
        [
            ("target.path", text("/etc/cron.d/x")),
            ("action", text("create"))
        ]
    );
    assert_eq!(key(decode("", "").unwrap(), &created("/etc/x")), []);
}

#[test]
fn about_is_checked_when_the_rule_is_loaded() {
    let refused = |extra: &str, tables: &str, expected: &str| {
        let error = decode(extra, tables).unwrap_err().to_string();
        assert!(error.contains(expected), "{error}");
    };
    refused("about = []", "", "`about` lists 1 to 4 fields");
    refused("about = [\"target.pth\"]", "", "target.pth");
    // A file change has no actor.
    refused("about = [\"actor.uid\"]", "", "actor.uid");
    let count = "\n[count]\nby = [\"target.path\"]\nat_least = 2\nwithin = \"1m\"\n";
    refused(
        "about = [\"target.path\"]",
        count,
        "`about` is for a rule on single events",
    );
}
