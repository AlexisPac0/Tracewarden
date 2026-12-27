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
    created_as(path, FileKind::File)
}

fn created_as(path: &str, kind: FileKind) -> Event {
    let after = FileState {
        kind,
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
            privilege: None,
        }),
        container: None,
        caused_by: None,
        seals: Vec::new(),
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

/// Whether a rule with this one condition fires.
fn fires(condition: &str, event: &Event) -> bool {
    let rule = decode("", "").unwrap();
    assert!(
        !rule.matches(&created("/home/a/x")),
        "the base rule is about /etc"
    );
    let text = format!(
        "format = \"tw.rule/1\"\nid = \"TW-FIL-901\"\ntitle = \"t\"\nseverity = \"low\"\n\
         attack = [\"T1098\"]\nlearn = \"files\"\ncategory = \"file_change\"\n[[match]]\n{condition}"
    );
    Rule::from_toml(Path::new("TW-FIL-901.toml"), text.as_bytes())
        .unwrap()
        .matches(event)
}

#[test]
fn a_suffix_finds_a_file_in_any_home() {
    let keys = "field = \"target.path\"\nsuffix = [\"/.ssh/rc\", \"/.ssh/authorized_keys\"]";
    for (path, expected) in [
        ("/home/a/.ssh/authorized_keys", true),
        ("/root/.ssh/rc", true),
        ("/home/a/.ssh/authorized_keys2", false),
        ("/home/a/x.ssh/authorized_keys", false),
        ("/home/a/.ssh", false),
    ] {
        assert_eq!(fires(keys, &created(path)), expected, "{path}");
    }
}

#[test]
fn a_list_of_prefixes_is_any_of_them() {
    let folders = "field = \"target.path\"\nprefix = [\"/etc/cron.d/\", \"/etc/udev/\"]";
    for (path, expected) in [
        ("/etc/cron.d/x", true),
        ("/etc/udev/rules.d/x", true),
        ("/etc/cron.daily/x", false),
    ] {
        assert_eq!(fires(folders, &created(path)), expected, "{path}");
    }
}

#[test]
fn the_kind_is_the_one_after_the_change() {
    let link = "field = \"target.after.kind\"\nequals = \"link\"";
    for (kind, expected) in [
        (FileKind::Link, true),
        (FileKind::File, false),
        (FileKind::Folder, false),
        (FileKind::Other, false),
    ] {
        assert_eq!(
            fires(link, &created_as("/etc/x", kind)),
            expected,
            "{kind:?}"
        );
    }
    let mut gone = created_as("/etc/x", FileKind::Link);
    if let Body::FileChange(file) = &mut gone.body {
        let before = *file.change.after().unwrap();
        file.change = Change::Deleted { before };
    }
    assert!(!fires(link, &gone));
    assert!(fires(
        "field = \"target.after.kind\"\npresent = false",
        &gone
    ));
}

#[test]
fn a_flag_is_not_what_an_alert_is_about() {
    let rule = |tables: &str| {
        let text = format!(
            "format = \"tw.rule/1\"\nid = \"TW-SVC-901\"\ntitle = \"t\"\nseverity = \"low\"\n\
             attack = [\"T1190\"]\nlearn = \"web\"\ncategory = \"web_request\"\n{tables}"
        );
        Rule::from_toml(Path::new("TW-SVC-901.toml"), text.as_bytes())
    };
    let matching = "[[match]]\nfield = \"target.status\"\nequals = 200\n";
    assert!(rule(&format!("about = [\"target.uri\"]\n{matching}")).is_ok());
    let count = "[count]\nby = [\"target.fallback\"]\nat_least = 2\nwithin = \"1m\"\n";
    for (tables, key) in [
        (
            format!("about = [\"target.fallback\"]\n{matching}"),
            "`about`",
        ),
        (format!("{matching}{count}"), "`by`"),
    ] {
        let error = rule(&tables).unwrap_err().to_string();
        assert!(
            error.contains(key) && error.contains("is there or not"),
            "{error}"
        );
    }
}
