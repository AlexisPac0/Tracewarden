//! End to end: events published on the bus reach the journal, in order, through the storage
//! subscriber thread.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use tw_core::EventBus;
use tw_core::journal::{self, Entry, Journal, JournalConfig, Verification};
use tw_core::storage;
use tw_schema::{
    Action, Argv, Body, Event, EventId, FilePath, Hostname, Process, ProcessTarget, Source, Target,
    Timestamp,
};

fn event(n: usize) -> Event {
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
                argv: Argv::truncating(["true".to_owned(), n.to_string()]),
            }),
        },
        container: None,
        caused_by: None,
    }
}

fn read_events(dir: &std::path::Path) -> Vec<(u64, Event)> {
    journal::read(dir)
        .unwrap()
        .map(|entry| match entry.unwrap() {
            Entry::Event { seq, event } => (seq, *event),
            other => panic!("unexpected entry {other:?}"),
        })
        .collect()
}

#[test]
fn events_published_on_the_bus_reach_the_journal_in_order() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    let config = JournalConfig {
        max_segment_bytes: 64 * 1024,
        ..JournalConfig::default()
    };
    let (journal, _report) = Journal::open(&dir, config).unwrap();

    let mut builder = EventBus::builder();
    let subscriber = builder.subscribe("storage", NonZeroUsize::new(4096).unwrap());
    let bus = builder.build();
    let storage = storage::spawn(subscriber, journal).unwrap();

    let events: Vec<Event> = (0..2000).map(event).collect();
    for e in &events {
        bus.publish(e.clone());
    }
    assert_eq!(bus.stats().dropped, 0);
    // Dropping the last bus handle tells the subscriber to finish and stop.
    drop(bus);
    let report = storage.join().unwrap();
    assert_eq!(report.written, 2000);
    assert_eq!(report.failed, 0);

    let read = read_events(&dir);
    assert_eq!(
        read.iter().map(|(seq, _)| *seq).collect::<Vec<_>>(),
        (1..=2000).collect::<Vec<_>>()
    );
    assert_eq!(read.into_iter().map(|(_, e)| e).collect::<Vec<_>>(), events);
    assert!(matches!(
        journal::verify(&dir).unwrap(),
        Verification::Intact(_)
    ));
}

#[test]
fn a_quiet_bus_keeps_the_storage_thread_alive_until_it_closes() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    let config = JournalConfig {
        fsync: journal::FsyncPolicy {
            max_records: std::num::NonZeroU32::new(1000).unwrap(),
            max_delay: Duration::from_millis(20),
        },
        ..JournalConfig::default()
    };
    let (journal, _report) = Journal::open(&dir, config).unwrap();
    let mut builder = EventBus::builder();
    let subscriber = builder.subscribe("storage", NonZeroUsize::new(16).unwrap());
    let bus = builder.build();
    let storage = storage::spawn(subscriber, journal).unwrap();

    bus.publish(event(0));
    // Several timeouts pass: the thread syncs and keeps waiting instead of stopping.
    std::thread::sleep(Duration::from_millis(100));
    assert!(!storage.is_finished());
    bus.publish(event(1));
    drop(bus);

    let started = Instant::now();
    let report = storage.join().unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(report.written, 2);
    assert_eq!(read_events(&dir).len(), 2);
}

#[test]
fn the_storage_thread_shows_the_journal_head_and_segments_while_it_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    let config = JournalConfig {
        max_segment_bytes: 4096,
        ..JournalConfig::default()
    };
    let (journal, _report) = Journal::open(&dir, config).unwrap();
    let mut builder = EventBus::builder();
    let subscriber = builder.subscribe("storage", NonZeroUsize::new(4096).unwrap());
    let bus = builder.build();
    let storage = storage::spawn(subscriber, journal).unwrap();
    let state = storage.journal_state();
    assert_eq!(state.read().head, None);
    assert_eq!(state.read().segments, 1);

    for n in 0..100 {
        bus.publish(event(n));
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while state.read().head.map(|anchor| anchor.seq) != Some(100) {
        assert!(
            Instant::now() < deadline,
            "head stuck at {:?}",
            state.read()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let shown = state.read();
    assert!(shown.segments > 1, "the test needs rotations");
    drop(bus);
    storage.join().unwrap();

    // What was shown is what is on disk.
    let Verification::Intact(summary) = journal::verify(&dir).unwrap() else {
        panic!("expected an intact journal");
    };
    assert_eq!(summary.segments, shown.segments);
    let (reopened, _report) = Journal::open(&dir, JournalConfig::default()).unwrap();
    assert_eq!(reopened.head(), shown.head);
}
