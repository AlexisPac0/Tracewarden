//! Tampering found on open is logged at error level, so it cannot go unnoticed.
//!
//! Alone in its own test binary: a subscriber set with `with_default` is per thread, and other
//! tests running at the same time could make `tracing` skip the event.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::fmt::{self, Write as _};
use std::fs;
use std::sync::{Arc, Mutex};

use tracing::field::Field;
use tracing::{Level, Metadata, span};
use tw_core::journal::{Journal, JournalConfig, SEGMENT_HEADER_LEN};
use tw_schema::{
    Action, Argv, Body, Event, EventId, FilePath, Hostname, Process, ProcessTarget, Source, Start,
    Target, Timestamp,
};

/// Keeps the level and fields of every event.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<(Level, String)>>>);

impl tracing::Subscriber for Capture {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}
    fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut text = String::new();
        event.record(&mut |field: &Field, value: &dyn fmt::Debug| {
            let _ = write!(text, "{}={value:?} ", field.name());
        });
        self.0
            .lock()
            .unwrap()
            .push((*event.metadata().level(), text));
    }
    fn enter(&self, _span: &span::Id) {}
    fn exit(&self, _span: &span::Id) {}
}

fn event() -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("test-host").unwrap(),
        source: Source::new("ebpf.exec").unwrap(),
        action: Action::new("exec").unwrap(),
        body: Body::Act {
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

#[test]
fn tampering_found_on_open_is_logged_at_error_level() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    let (mut journal, _report) = Journal::open(&dir, JournalConfig::default()).unwrap();
    journal.append(&event()).unwrap();
    journal.close().unwrap();
    let segment = dir.join("00000000000000000001.twj");
    let mut bytes = fs::read(&segment).unwrap();
    bytes[SEGMENT_HEADER_LEN + 60] ^= 0x01;
    fs::write(&segment, &bytes).unwrap();

    let capture = Capture::default();
    let (_journal, report) = tracing::subscriber::with_default(capture.clone(), || {
        Journal::open(&dir, JournalConfig::default()).unwrap()
    });
    let tampering = report.tampered.unwrap();

    let events = capture.0.lock().unwrap();
    let errors: Vec<&String> = events
        .iter()
        .filter(|(level, _)| *level == Level::ERROR)
        .map(|(_, text)| text)
        .collect();
    assert_eq!(errors.len(), 1, "{events:?}");
    assert!(errors[0].contains("tamper"), "{}", errors[0]);
    assert!(errors[0].contains("record was modified"), "{}", errors[0]);
    let quarantine = tampering.quarantine.display().to_string();
    assert!(errors[0].contains(&quarantine), "{}", errors[0]);
}
