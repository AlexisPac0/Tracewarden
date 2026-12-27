//! Alerts in the journal, as record kind 4 (ADR 0013): they share the chain with events, read
//! back in order, survive reopening and verification, and an alert the format refuses is never
//! written.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::path::{Path, PathBuf};

use tw_core::journal::{self, Entry, Journal, JournalConfig, JournalError, Verification};
use tw_schema::alert::{
    Alert, Body, Collected, CollectedValue, Detection, EventsDropped, FeatureId, KeyField, RuleRef,
    Severity, Value,
};
use tw_schema::{
    Action, Argv, Event, EventId, FilePath, Hostname, Process, ProcessTarget, RawText, Source,
    Start, Target, Timestamp,
};

fn event() -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("test-host").unwrap(),
        source: Source::new("ebpf.exec").unwrap(),
        action: Action::new("exec").unwrap(),
        body: tw_schema::Body::Act {
            actor: Process {
                pid: 100,
                ppid: Some(1),
                uid: 1000,
                exe: FilePath::new("/usr/bin/bash").unwrap(),
            },
            target: Target::Process(ProcessTarget {
                exe: FilePath::new("/usr/bin/true").unwrap(),
                argv: Argv::truncating(["true"]),
                start: Start::default(),
            }),
        },
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

/// A brute-force detection, with a username that is not UTF-8 and holds an escape sequence.
fn detection(trigger: EventId) -> Alert {
    Alert {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("test-host").unwrap(),
        feature: FeatureId::new("TW-IDN-001").unwrap(),
        severity: Severity::High,
        title: "Five failed logins from one source in two minutes".to_owned(),
        rule: Some(RuleRef {
            file: RawText::new("identity/TW-IDN-001.toml").unwrap(),
            sha256: "ab".repeat(32).parse().unwrap(),
            severity: None,
        }),
        suppressed: None,
        body: Body::Detection(Detection {
            key: vec![KeyField {
                field: "target.source_ip".to_owned(),
                value: Value::Ip("203.0.113.7".parse().unwrap()),
            }],
            first: Timestamp::now(),
            last: Timestamp::now(),
            count: 5,
            repeat: false,
            events: vec![trigger],
            trigger,
            collected: vec![Collected {
                field: "target.user".to_owned(),
                values: vec![CollectedValue {
                    value: Value::Text(RawText::new(&b"\xff\x1b[2Jroot"[..]).unwrap()),
                    cut: false,
                }],
                others: 0,
            }],
        }),
    }
}

fn engine_drops() -> Alert {
    Alert {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("test-host").unwrap(),
        feature: FeatureId::new("TW-SELF-008").unwrap(),
        severity: Severity::High,
        title: "The engine missed events".to_owned(),
        rule: None,
        suppressed: None,
        body: Body::EventsDropped(EventsDropped {
            dropped: 10,
            dropped_total: 10,
        }),
    }
}

fn journal_dir() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    (tmp, dir)
}

fn open(dir: &Path) -> Journal {
    let config = JournalConfig {
        max_segment_bytes: 4096,
        ..JournalConfig::default()
    };
    let (journal, report) = Journal::open(dir, config).unwrap();
    assert!(report.is_clean(), "unexpected open report: {report:?}");
    journal
}

#[derive(Debug, PartialEq)]
enum Read {
    Event(u64, Event),
    Alert(u64, Alert),
}

fn read_all(dir: &Path) -> Vec<Read> {
    journal::read(dir)
        .unwrap()
        .map(|entry| match entry.unwrap() {
            Entry::Event { seq, event } => Read::Event(seq, *event),
            Entry::Alert { seq, alert } => Read::Alert(seq, *alert),
            other => panic!("unexpected entry {other:?}"),
        })
        .collect()
}

#[test]
fn alerts_and_events_share_the_chain_and_read_back_in_order() {
    let (_tmp, dir) = journal_dir();
    let mut journal = open(&dir);
    let mut expected = Vec::new();
    // Enough records to cross several 4 KiB segments.
    for _ in 0..20 {
        let event = event();
        let alert = detection(event.id);
        let seq = journal.append(&event).unwrap();
        expected.push(Read::Event(seq, event));
        let seq = journal.append_alert(&alert).unwrap();
        expected.push(Read::Alert(seq, alert));
    }
    journal.close().unwrap();
    let Verification::Intact(summary) = journal::verify(&dir).unwrap() else {
        panic!("journal not intact");
    };
    assert!(summary.segments > 1, "{} segment", summary.segments);

    // Reopening continues the chain after the last alert.
    let mut journal = open(&dir);
    let alert = engine_drops();
    assert_eq!(journal.append_alert(&alert).unwrap(), 41);
    expected.push(Read::Alert(41, alert));
    journal.close().unwrap();

    assert_eq!(read_all(&dir), expected);
    let Verification::Intact(summary) = journal::verify(&dir).unwrap() else {
        panic!("journal not intact");
    };
    assert_eq!(summary.records, 41);
}

#[test]
fn an_alert_the_format_refuses_is_never_written() {
    let (_tmp, dir) = journal_dir();
    let mut journal = open(&dir);
    let mut bad = engine_drops();
    bad.title = String::new();
    assert!(matches!(
        journal.append_alert(&bad),
        Err(JournalError::Encode(_))
    ));
    // Nothing was written: the next record takes sequence number 1.
    assert_eq!(journal.append_alert(&engine_drops()).unwrap(), 1);
    journal.close().unwrap();
    assert_eq!(read_all(&dir).len(), 1);
}
