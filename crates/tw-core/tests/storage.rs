//! End to end: events published on the bus, and alerts from the engine, reach the journal, in
//! order, through the storage subscriber thread.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::num::NonZeroUsize;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use tw_core::EventBus;
use tw_core::engine::Raised;
use tw_core::history::HistoryKeeper;
use tw_core::journal::{self, Entry, Journal, JournalConfig, Verification};
use tw_core::storage;
use tw_schema::alert::{Alert, EventsDropped, FeatureId, Severity};
use tw_schema::{
    Action, Argv, Body, Event, EventId, FilePath, Hostname, PortTarget, Process, ProcessTarget,
    Protocol, Source, Start, Target, Timestamp,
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
                start: Start::default(),
            }),
        },
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

/// An alert channel whose sender is already gone: a storage thread with no engine.
fn no_alerts() -> Receiver<Raised> {
    mpsc::sync_channel(1).1
}

fn host() -> Hostname {
    Hostname::new("test-host").unwrap()
}

fn alert(dropped: u64) -> Alert {
    Alert {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("test-host").unwrap(),
        feature: FeatureId::new("TW-SELF-008").unwrap(),
        severity: Severity::High,
        title: "The engine missed events".to_owned(),
        rule: None,
        suppressed: None,
        body: tw_schema::alert::Body::EventsDropped(EventsDropped {
            dropped,
            dropped_total: dropped,
        }),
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
    let storage = storage::spawn(
        subscriber,
        journal,
        no_alerts(),
        host(),
        HistoryKeeper::default(),
    )
    .unwrap();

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
    let storage = storage::spawn(
        subscriber,
        journal,
        no_alerts(),
        host(),
        HistoryKeeper::default(),
    )
    .unwrap();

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
    let storage = storage::spawn(
        subscriber,
        journal,
        no_alerts(),
        host(),
        HistoryKeeper::default(),
    )
    .unwrap();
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

#[test]
fn alerts_reach_the_journal_and_storage_waits_for_the_last_one_after_the_bus_closes() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    let (journal, _report) = Journal::open(&dir, JournalConfig::default()).unwrap();
    let mut builder = EventBus::builder();
    let subscriber = builder.subscribe("storage", NonZeroUsize::new(16).unwrap());
    let bus = builder.build();
    let (alerts, received) = mpsc::sync_channel(4);
    let storage = storage::spawn(
        subscriber,
        journal,
        received,
        host(),
        HistoryKeeper::default(),
    )
    .unwrap();

    bus.publish(event(0));
    alerts.send(alert(1).into()).unwrap();
    drop(bus);
    // The engine may still hand over alerts after the bus closed: storage waits for them.
    std::thread::sleep(Duration::from_millis(100));
    assert!(!storage.is_finished());
    alerts.send(alert(2).into()).unwrap();
    drop(alerts);

    let report = storage.join().unwrap();
    assert_eq!((report.written, report.failed), (1, 0));
    assert_eq!((report.alerts_written, report.alerts_lost), (2, 0));
    let dropped: Vec<u64> = journal::read(&dir)
        .unwrap()
        .filter_map(|entry| match entry.unwrap() {
            Entry::Alert { alert, .. } => match alert.body {
                tw_schema::alert::Body::EventsDropped(body) => Some(body.dropped),
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(dropped, [1, 2]);
    assert!(matches!(
        journal::verify(&dir).unwrap(),
        Verification::Intact(_)
    ));
}

#[test]
fn a_flood_of_alerts_never_holds_events_back() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    let (journal, _report) = Journal::open(&dir, JournalConfig::default()).unwrap();
    let mut builder = EventBus::builder();
    let subscriber = builder.subscribe("storage", NonZeroUsize::new(16).unwrap());
    let bus = builder.build();
    bus.publish(event(0));
    bus.publish(event(1));
    drop(bus);
    let flood = storage::ALERTS_PER_EVENT + 10;
    let (alerts, received) = mpsc::sync_channel(flood);
    for n in 0..flood {
        alerts.send(alert(n as u64).into()).unwrap();
    }
    drop(alerts);
    let storage = storage::spawn(
        subscriber,
        journal,
        received,
        host(),
        HistoryKeeper::default(),
    )
    .unwrap();
    storage.join().unwrap();

    // A batch of alerts, then an event, then the rest of the alerts, then the next event.
    let kinds: Vec<char> = journal::read(&dir)
        .unwrap()
        .filter_map(|entry| match entry.unwrap() {
            Entry::Alert { .. } => Some('a'),
            Entry::Event { .. } => Some('e'),
            _ => None,
        })
        .collect();
    let expected: Vec<char> = std::iter::repeat_n('a', storage::ALERTS_PER_EVENT)
        .chain(['e'])
        .chain(std::iter::repeat_n('a', 10))
        .chain(['e'])
        .collect();
    assert_eq!(kinds, expected);
}

#[test]
fn an_alert_the_journal_refuses_is_counted_and_storage_goes_on() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    let (journal, _report) = Journal::open(&dir, JournalConfig::default()).unwrap();
    let mut builder = EventBus::builder();
    let subscriber = builder.subscribe("storage", NonZeroUsize::new(16).unwrap());
    let bus = builder.build();
    let (alerts, received) = mpsc::sync_channel(4);
    let storage = storage::spawn(
        subscriber,
        journal,
        received,
        host(),
        HistoryKeeper::default(),
    )
    .unwrap();

    let mut refused = alert(1);
    refused.title = String::new();
    alerts.send(refused.into()).unwrap();
    alerts.send(alert(2).into()).unwrap();
    drop(alerts);
    drop(bus);
    let report = storage.join().unwrap();
    // The alert that no journal could take is lost, and a TW-SELF-010 alert says so at once.
    assert_eq!((report.alerts_written, report.alerts_lost), (2, 1));
    let features: Vec<String> = journal::read(&dir)
        .unwrap()
        .map(|entry| match entry.unwrap() {
            Entry::Alert { alert, .. } => alert.feature.to_string(),
            other => panic!("unexpected entry {other:?}"),
        })
        .collect();
    assert_eq!(features, ["TW-SELF-010", "TW-SELF-008"]);
}

/// Sends 40 alerts to a journal whose folder was moved away, so that no segment can be created
/// once the current one is full; `back` puts it back before storage stops. Windows does not let a folder in use be moved.
#[cfg(unix)]
fn alerts_without_a_folder(back: bool) -> (storage::StorageReport, usize) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    let away = tmp.path().join("away");
    let config = JournalConfig {
        max_segment_bytes: 4096,
        ..JournalConfig::default()
    };
    let (journal, _report) = Journal::open(&dir, config).unwrap();
    let mut builder = EventBus::builder();
    let subscriber = builder.subscribe("storage", NonZeroUsize::new(16).unwrap());
    let bus = builder.build();
    // A channel without a queue: once an alert is sent, storage is done with those before.
    let (alerts, received) = mpsc::sync_channel(0);
    let storage = storage::spawn(
        subscriber,
        journal,
        received,
        host(),
        HistoryKeeper::default(),
    )
    .unwrap();
    std::fs::rename(&dir, &away).unwrap();
    drop(bus);
    for n in 0..40 {
        alerts.send(alert(n).into()).unwrap();
    }
    if back {
        std::fs::rename(&away, &dir).unwrap();
    }
    drop(alerts);
    let report = storage.join().unwrap();
    let dir = if back { dir } else { away };
    assert!(matches!(
        journal::verify(&dir).unwrap(),
        Verification::Intact(_)
    ));
    (report, journal::read(&dir).unwrap().count())
}

#[cfg(unix)]
#[test]
fn alerts_the_journal_refused_are_written_when_it_works_again() {
    let (report, in_journal) = alerts_without_a_folder(true);
    assert_eq!((report.alerts_written, report.alerts_lost), (40, 0));
    assert_eq!(in_journal, 40);
}

#[cfg(unix)]
#[test]
fn alerts_the_journal_never_took_are_counted_as_lost() {
    let (report, in_journal) = alerts_without_a_folder(false);
    assert!(report.alerts_lost > 0, "{report:?}");
    assert_eq!(report.alerts_written + report.alerts_lost, 40);
    assert_eq!(in_journal as u64, report.alerts_written);
}

#[test]
fn the_history_follows_what_reaches_the_journal_and_does_not_wait_for_the_end() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("history.json");
    let (journal, _) = Journal::open(tmp.path().join("journal"), JournalConfig::default()).unwrap();
    let mut builder = EventBus::builder();
    let subscriber = builder.subscribe("storage", NonZeroUsize::new(16).unwrap());
    let bus = builder.build();
    let (alerts, received) = mpsc::sync_channel(1);
    let keeper = HistoryKeeper::open(file.clone());
    let history = keeper.view();
    let storage = storage::spawn(subscriber, journal, received, host(), keeper).unwrap();

    let mut opened = event(0);
    if let Body::Act { target, .. } = &mut opened.body {
        *target = Target::Port(PortTarget {
            protocol: Protocol::Tcp,
            address: "0.0.0.0".parse().unwrap(),
            number: 4444,
            is_new: true,
        });
    }
    bus.publish(opened);
    alerts.send(alert(1).into()).unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    while !file.exists() {
        assert!(Instant::now() < deadline, "never written");
        std::thread::sleep(Duration::from_millis(20));
    }
    let shown = history.read();
    assert_eq!(shown.alerts.len(), 1);
    assert_eq!(shown.alerts[0].feature, "TW-SELF-008");
    assert_eq!(shown.activity.len(), 1);
    assert_eq!(shown.activity[0].network, 1);

    drop((bus, alerts));
    storage.join().unwrap();
}
