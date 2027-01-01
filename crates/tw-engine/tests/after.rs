//! `[after]`: a rule about what a program does once another rule fired on it (ADR 0047).

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::fs;
use std::path::Path;

use tw_engine::{
    CollectedValue, Did, Firing, KeyValue, Rule, RuleError, RuleState, Severity, Signal, TreeKind,
    load_tree,
};
use tw_schema::{
    Action, Body, ConnectionTarget, Event, EventId, FilePath, FileTarget, Hostname, Process,
    Secret, Source, Target, Timestamp,
};

/// 2026-12-05 15:51:02 UTC, in nanoseconds.
const BASE: i128 = 1_796_485_862_000_000_000;
const SECOND: i128 = 1_000_000_000;
const MINUTE: i128 = 60 * SECOND;

const THIEF: &str = "/home/al/Downloads/game";
const COOKIES: &str = "/home/al/.mozilla/firefox/x.default/cookies.sqlite";
const FAR: &str = "203.0.113.9";

fn at(nanos: i128) -> Timestamp {
    Timestamp::from_unix_nanos(BASE + nanos).unwrap()
}

const AFTER: &str = "[after]\nrules = [\"TW-FIL-901\"]\nwithin = \"10m\"\n";

fn text(category: &str, about: &str, tables: &str) -> String {
    format!(
        "format = \"tw.rule/2\"\nid = \"TW-NET-901\"\ntitle = \"t\"\nseverity = \"critical\"\n\
         attack = [\"T1041\"]\nlearn = \"stolen-secrets\"\ncategory = \"{category}\"\n{about}\n\
         [[match]]\nfield = \"source\"\nequals = \"test\"\n{tables}"
    )
}

fn decode(category: &str, about: &str, tables: &str) -> Result<Rule, RuleError> {
    Rule::from_toml(
        Path::new("TW-NET-901.toml"),
        text(category, about, tables).as_bytes(),
    )
}

fn rule() -> RuleState {
    let about = "about = [\"actor.exe\", \"target.remote_ip\"]\n";
    RuleState::new(decode("connection", about, AFTER).unwrap())
}

fn event(pid: u32, ppid: Option<u32>, exe: &str, target: Target, time: i128) -> Event {
    Event {
        id: EventId::generate(),
        time: at(time),
        host: Hostname::new("pc").unwrap(),
        source: Source::new("test").unwrap(),
        action: Action::new("x").unwrap(),
        body: Body::Act {
            actor: Process {
                pid,
                ppid,
                uid: 1000,
                exe: FilePath::new(exe).unwrap(),
            },
            target,
        },
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

fn read_by(pid: u32, exe: &str, path: &str, time: i128) -> Event {
    let file = FileTarget {
        path: FilePath::new(path).unwrap(),
        secret: Some(Secret::Browser),
        scrambled: false,
        script: None,
        assistant: None,
    };
    event(pid, Some(1), exe, Target::File(file), time)
}

fn goes_from(pid: u32, ppid: Option<u32>, exe: &str, time: i128) -> Event {
    let connection = ConnectionTarget {
        protocol: tw_schema::Protocol::Tcp,
        program: FilePath::new(exe).unwrap(),
        ip: FAR.parse().unwrap(),
        port: 443,
        is_new: false,
    };
    event(pid, ppid, exe, Target::Connection(connection), time)
}

fn read(time: i128) -> Event {
    read_by(42, THIEF, COOKIES, time)
}

fn goes(time: i128) -> Event {
    goes_from(42, Some(1), THIEF, time)
}

fn fired(signals: Vec<Signal>) -> Option<Firing> {
    match signals.as_slice() {
        [] | [Signal::Again(_)] => None,
        [Signal::Fired(firing)] => Some(firing.clone()),
        other => panic!("not one firing: {other:?}"),
    }
}

/// The rule that is followed fired on `event`.
fn cause(state: &mut RuleState, event: &Event) -> Option<Firing> {
    fired(state.observe_cause(event, event.time))
}

fn own(state: &mut RuleState, event: &Event) -> Option<Firing> {
    fired(state.observe(event, event.time))
}

fn bytes(value: &str) -> KeyValue {
    KeyValue::Bytes(value.as_bytes().to_vec())
}

#[test]
fn it_fires_when_the_same_process_does_both() {
    let mut state = rule();
    let (read, goes) = (read(0), goes(3 * SECOND));
    assert_eq!(cause(&mut state, &read), None);
    let firing = own(&mut state, &goes).unwrap();
    assert_eq!(firing.rule.as_str(), "TW-NET-901");
    assert_eq!(firing.severity, Severity::Critical);
    assert_eq!(
        firing.key,
        [
            ("actor.exe", bytes(THIEF)),
            ("target.remote_ip", KeyValue::Ip(FAR.parse().unwrap()))
        ]
    );
    assert_eq!((firing.first, firing.last), (read.time, goes.time));
    assert_eq!(firing.events, [read.id, goes.id]);
    assert_eq!(firing.trigger, goes.id);
    let value = CollectedValue {
        value: bytes(COOKIES),
        cut: false,
    };
    assert_eq!(firing.collected[0].field, "target.path");
    assert_eq!(firing.collected[0].values, [value]);
}

#[test]
fn either_can_come_first() {
    // The source of connections is slow, or the program was connected already.
    for (read_at, goes_at) in [(3 * SECOND, 0), (0, 3 * SECOND)] {
        let mut state = rule();
        let (read, goes) = (read(read_at), goes(goes_at));
        assert_eq!(own(&mut state, &goes), None);
        let firing = fired(state.observe_cause(&read, at(5 * SECOND))).unwrap();
        assert_eq!(firing.trigger, read.id);
        assert_eq!(
            (firing.first, firing.last),
            (at(0), at(3 * SECOND)),
            "in the order of what happened"
        );
        assert_eq!(firing.key[0], ("actor.exe", bytes(THIEF)));
    }
}

#[test]
fn one_without_the_other_says_nothing() {
    let mut state = rule();
    assert_eq!(cause(&mut state, &read(0)), None);
    assert_eq!(
        own(&mut state, &goes_from(43, Some(1), THIEF, SECOND)),
        None,
        "the same program, but another process"
    );
    assert_eq!(
        own(&mut state, &goes_from(1, None, "/usr/bin/init", SECOND)),
        None,
        "the one that started it is not it"
    );
}

#[test]
fn what_it_starts_counts_as_itself() {
    let mut state = rule();
    cause(&mut state, &read(0));
    let child = goes_from(50, Some(42), "/usr/bin/curl", SECOND);
    let firing = own(&mut state, &child).unwrap();
    assert_eq!(firing.key[0], ("actor.exe", bytes("/usr/bin/curl")));
}

/// The number of each process, and when it was seen.
fn who(who: &[Did]) -> Vec<(u32, Timestamp)> {
    who.iter().map(|did| (did.process.pid, did.time)).collect()
}

#[test]
fn it_says_who_did_it_the_one_that_goes_out_first() {
    let mut state = rule();
    cause(&mut state, &read(0));
    let firing = own(&mut state, &goes(SECOND)).unwrap();
    assert_eq!(who(&firing.who), [(42, at(SECOND))], "it did both");
    let mut state = rule();
    cause(&mut state, &read(0));
    cause(
        &mut state,
        &read_by(42, THIEF, "/home/al/other", SECOND / 2),
    );
    let child = goes_from(50, Some(42), "/usr/bin/curl", SECOND);
    let firing = own(&mut state, &child).unwrap();
    assert_eq!(who(&firing.who), [(50, at(SECOND)), (42, at(0))]);
    // Whichever comes first.
    let mut state = rule();
    own(&mut state, &child);
    let firing = fired(state.observe_cause(&read(2 * SECOND), at(2 * SECOND))).unwrap();
    assert_eq!(who(&firing.who), [(50, at(SECOND)), (42, at(2 * SECOND))]);
}

#[test]
fn what_is_not_told_again_is_known_all_the_same() {
    let mut state = rule();
    let mut run = |pid: u32, time: i128| {
        cause(&mut state, &read_by(pid, THIEF, COOKIES, time));
        let goes = goes_from(pid, Some(1), THIEF, time + SECOND);
        state.observe(&goes, goes.time)
    };
    assert!(matches!(run(42, 0).as_slice(), [Signal::Fired(_)]));
    let second = run(43, MINUTE);
    let [Signal::Again(again)] = second.as_slice() else {
        panic!("{second:?}");
    };
    assert_eq!(again.rule.as_str(), "TW-NET-901");
    assert_eq!(who(&again.who), [(43, at(MINUTE + SECOND))]);
}

#[test]
fn too_far_apart_is_not_together() {
    for (apart, is_together) in [(10 * MINUTE, true), (10 * MINUTE + 1, false)] {
        let mut state = rule();
        cause(&mut state, &read(0));
        assert_eq!(own(&mut state, &goes(apart)).is_some(), is_together);
        let mut state = rule();
        own(&mut state, &goes(0));
        assert_eq!(cause(&mut state, &read(apart)).is_some(), is_together);
    }
}

#[test]
fn a_process_is_told_once_unless_its_alert_was_held_back() {
    let mut state = rule();
    cause(&mut state, &read(0));
    assert!(own(&mut state, &goes(SECOND)).is_some());
    assert_eq!(own(&mut state, &goes(2 * SECOND)), None);
    assert_eq!(cause(&mut state, &read(3 * SECOND)), None);
    let mut state = rule();
    cause(&mut state, &read(0));
    assert!(own(&mut state, &goes(SECOND)).is_some());
    state.take_back();
    assert!(own(&mut state, &goes(2 * SECOND)).is_some());
    // Only what the last event raised.
    own(&mut state, &goes(3 * SECOND));
    state.take_back();
    assert_eq!(own(&mut state, &goes(4 * SECOND)), None);
}

#[test]
fn a_program_that_does_the_same_again_is_told_once_an_hour() {
    let mut state = rule();
    let mut run = |pid: u32, path: &str, ip: &str, time: i128| {
        cause(&mut state, &read_by(pid, THIEF, path, time));
        let mut goes = goes_from(pid, Some(1), THIEF, time + SECOND);
        if let Body::Act {
            target: Target::Connection(to),
            ..
        } = &mut goes.body
        {
            to.ip = ip.parse().unwrap();
        }
        own(&mut state, &goes).is_some()
    };
    assert!(run(42, COOKIES, FAR, 0));
    assert!(!run(43, COOKIES, FAR, MINUTE), "another process");
    assert!(run(44, COOKIES, "203.0.113.10", 2 * MINUTE), "elsewhere");
    let key = "/home/al/.ssh/id_ed25519";
    assert!(run(45, key, FAR, 3 * MINUTE), "with something else");
    assert!(!run(46, key, FAR, 59 * MINUTE));
    assert!(run(47, COOKIES, FAR, 61 * MINUTE), "an hour later");
}

#[test]
fn every_file_is_named_once() {
    let mut state = rule();
    let other = "/home/al/.mozilla/firefox/x.default/logins.json";
    for (path, time) in [(COOKIES, 0), (other, SECOND), (COOKIES, 2 * SECOND)] {
        cause(&mut state, &read_by(42, THIEF, path, time));
    }
    cause(
        &mut state,
        &read_by(43, "/usr/bin/cp", "/home/al/.ssh/id", 0),
    );
    let firing = own(&mut state, &goes(3 * SECOND)).unwrap();
    let values: Vec<_> = firing.collected[0]
        .values
        .iter()
        .map(|kept| kept.value.clone())
        .collect();
    assert_eq!(values, [bytes(COOKIES), bytes(other)]);
    assert_eq!(firing.first, at(0));
}

#[test]
fn two_rules_that_fired_on_one_event_are_one_event() {
    let mut state = rule();
    let read = read(0);
    cause(&mut state, &read);
    cause(&mut state, &read);
    assert_eq!(state.keys(), 1);
}

#[test]
fn what_waits_is_bounded_and_what_is_dropped_is_said() {
    let mut state = rule();
    let mut said = 0;
    for pid in 0..1000 {
        for signal in state.observe_cause(&read_by(pid, THIEF, COOKIES, 0), at(0)) {
            match signal {
                Signal::StateFull(_) => said += 1,
                other => panic!("{other:?}"),
            }
        }
    }
    assert_eq!(state.keys(), 256);
    assert_eq!(state.counters().evicted, 744);
    assert_eq!(said, 1, "once an hour");
    let last = goes_from(999, None, THIEF, SECOND);
    assert!(own(&mut state, &last).is_some());
}

#[test]
fn what_is_old_or_ahead_of_the_clock_does_not_count() {
    let mut state = rule();
    assert_eq!(state.observe_cause(&read(0), at(61 * MINUTE)), []);
    assert_eq!(state.observe_cause(&read(6 * MINUTE), at(0)), []);
    let counters = state.counters();
    assert_eq!((counters.too_old, counters.ahead), (1, 1));
    assert_eq!(state.keys(), 0);
    // What waited is let go in the end.
    cause(&mut state, &read(0));
    assert_eq!(state.keys(), 1);
    own(&mut state, &goes_from(7, None, "/usr/bin/x", 61 * MINUTE));
    assert_eq!(state.keys(), 0);
}

#[test]
fn a_rule_that_follows_none_has_no_cause() {
    let rule = decode("connection", "", "").unwrap();
    assert!(rule.after().is_none());
    let mut state = RuleState::new(rule);
    assert_eq!(state.observe_cause(&read(0), at(0)), []);
    assert!(own(&mut state, &goes(0)).is_some());
}

#[test]
fn the_table_is_checked_when_the_rule_is_loaded() {
    let rule = decode("connection", "", AFTER).unwrap();
    let names: Vec<&str> = rule
        .after()
        .unwrap()
        .rules()
        .iter()
        .map(|id| id.as_str())
        .collect();
    assert_eq!(names, ["TW-FIL-901"]);
    let first = text("connection", "", AFTER).replace("tw.rule/2", "tw.rule/1");
    let error = Rule::from_toml(Path::new("TW-NET-901.toml"), first.as_bytes());
    let error = error.unwrap_err().to_string();
    assert!(
        error.contains("`after` takes format = \"tw.rule/2\""),
        "{error}"
    );
    let refused = |category: &str, tables: &str, expected: &str| {
        let error = decode(category, "", tables).unwrap_err().to_string();
        assert!(error.contains(expected), "`{expected}` not in: {error}");
    };
    let table =
        |rules: &str, within: &str| format!("[after]\nrules = {rules}\nwithin = \"{within}\"\n");
    refused("connection", &table("[]", "1m"), "1 to 16");
    refused("connection", &table("[\"x\"]", "1m"), "must look like");
    refused(
        "connection",
        &table("[\"TW-NET-901\"]", "1m"),
        "is this rule",
    );
    let twice = "[\"TW-FIL-901\", \"TW-FIL-901\"]";
    refused("connection", &table(twice, "1m"), "already");
    refused("connection", &table("[\"TW-FIL-901\"]", "2h"), "at most 1h");
    refused("connection", &table("[\"TW-FIL-901\"]", "0s"), "within");
    refused(
        "connection",
        "[after]\nrules = [\"TW-FIL-901\"]\n",
        "within",
    );
    refused("connection", &format!("{AFTER}by = []\n"), "by");
    refused("web_request", AFTER, "follows a program");
    let counted = "[count]\nby = [\"target.remote_ip\"]\nat_least = 2\nwithin = \"1m\"\n";
    refused(
        "connection",
        &format!("{counted}{AFTER}"),
        "without `count`",
    );
}

#[test]
fn a_rule_must_follow_one_that_is_loaded_and_stands_alone() {
    let tree = |files: &[(&str, String)]| {
        let folder = tempfile::tempdir().unwrap();
        fs::create_dir(folder.path().join("x")).unwrap();
        for (id, text) in files {
            fs::write(folder.path().join(format!("x/{id}.toml")), text).unwrap();
        }
        load_tree(folder.path(), TreeKind::Fixtures)
            .map(|rules| rules.len())
            .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())
    };
    let follows = text("connection", "", AFTER);
    let alone = text("connection", "", "").replace("TW-NET-901", "TW-FIL-901");
    let both = [("TW-NET-901", follows.clone()), ("TW-FIL-901", alone)];
    assert_eq!(tree(&both), Ok(2), "whatever their order");
    let errors = tree(&[("TW-NET-901", follows.clone())]).unwrap_err();
    assert!(errors[0].contains("names TW-FIL-901"), "{errors:?}");
    let other = AFTER.replace("901", "902");
    let chained = text("connection", "", &other).replace("TW-NET-901", "TW-FIL-901");
    let end = text("connection", "", "").replace("TW-NET-901", "TW-FIL-902");
    let errors = tree(&[
        ("TW-NET-901", follows),
        ("TW-FIL-901", chained),
        ("TW-FIL-902", end),
    ])
    .unwrap_err();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("follows other rules itself"));
}
