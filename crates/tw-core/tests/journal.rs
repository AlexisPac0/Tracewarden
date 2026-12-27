//! Journal writer and reader: round trips, rotation, reopening, fsync policy, permissions.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::fs;
use std::num::NonZeroU32;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tw_core::journal::{self, Entry, FsyncPolicy, Journal, JournalConfig, JournalError};
use tw_schema::{
    Action, Argv, Body, Event, EventId, FilePath, Hostname, Process, ProcessTarget, Source, Start,
    Target, Timestamp,
};

fn event(n: usize) -> Event {
    let n_text = n.to_string();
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
                argv: Argv::truncating(["true", n_text.as_str()]),
                start: Start::default(),
            }),
        },
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

fn small_segments() -> JournalConfig {
    JournalConfig {
        max_segment_bytes: 4096,
        ..JournalConfig::default()
    }
}

fn journal_dir() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    (tmp, dir)
}

fn open(dir: &Path, config: JournalConfig) -> Journal {
    let (journal, report) = Journal::open(dir, config).unwrap();
    assert!(report.is_clean(), "unexpected open report: {report:?}");
    journal
}

/// Every event in the journal, with its sequence number.
fn read_events(dir: &Path) -> Vec<(u64, Event)> {
    journal::read(dir)
        .unwrap()
        .map(|entry| match entry.unwrap() {
            Entry::Event { seq, event } => (seq, *event),
            other => panic!("unexpected entry {other:?}"),
        })
        .collect()
}

fn segment_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "twj"))
        .collect();
    files.sort();
    files
}

/// Checks that nobody else can open `path`: a mode on Linux, an access list on Windows.
fn assert_private(path: &Path) {
    #[cfg(unix)]
    {
        let meta = fs::metadata(path).unwrap();
        let expected = if meta.is_dir() { 0o700 } else { 0o600 };
        assert_eq!(meta.permissions().mode() & 0o777, expected);
    }
    #[cfg(windows)]
    assert_eq!(tw_os::access::stranger(path).unwrap(), None);
}

#[test]
fn a_new_journal_is_a_private_directory_with_one_empty_segment() {
    let (_tmp, dir) = journal_dir();
    let _journal = open(&dir, JournalConfig::default());

    assert_private(&dir);
    let segments = segment_files(&dir);
    assert_eq!(segments.len(), 1);
    assert!(segments[0].ends_with("00000000000000000001.twj"));
    assert_private(&segments[0]);
    assert_eq!(
        fs::metadata(&segments[0]).unwrap().len(),
        journal::SEGMENT_HEADER_LEN as u64
    );
}

#[test]
fn appended_events_read_back_in_order() {
    let (_tmp, dir) = journal_dir();
    let mut journal = open(&dir, JournalConfig::default());
    let events: Vec<Event> = (0..10).map(event).collect();
    for (i, e) in events.iter().enumerate() {
        assert_eq!(journal.append(e).unwrap(), i as u64 + 1);
    }
    journal.close().unwrap();

    let read = read_events(&dir);
    assert_eq!(
        read.iter().map(|(seq, _)| *seq).collect::<Vec<_>>(),
        (1..=10).collect::<Vec<_>>()
    );
    assert_eq!(read.into_iter().map(|(_, e)| e).collect::<Vec<_>>(), events);
}

#[test]
fn rotation_spreads_records_over_several_segments() {
    let (_tmp, dir) = journal_dir();
    let mut journal = open(&dir, small_segments());
    let events: Vec<Event> = (0..200).map(event).collect();
    for e in &events {
        journal.append(e).unwrap();
    }
    journal.close().unwrap();

    let segments = segment_files(&dir);
    assert!(segments.len() > 3, "only {} segments", segments.len());
    for segment in &segments {
        assert!(fs::metadata(segment).unwrap().len() <= 4096);
        assert_private(segment);
    }
    // Each file is named after the sequence number of its first record.
    let read = read_events(&dir);
    assert_eq!(read.len(), 200);
    assert_eq!(
        read.iter().map(|(_, e)| e.clone()).collect::<Vec<_>>(),
        events
    );
    let first_seqs: Vec<String> = segments
        .iter()
        .map(|p| p.file_stem().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(first_seqs[0], "00000000000000000001");
    assert!(first_seqs.windows(2).all(|w| w[0] < w[1]));
}

#[test]
fn a_record_larger_than_a_segment_gets_a_segment_of_its_own() {
    let (_tmp, dir) = journal_dir();
    let mut journal = open(&dir, small_segments());
    journal.append(&event(1)).unwrap();
    let mut big = event(2);
    let Body::Act { target, .. } = &mut big.body else {
        panic!("event() builds a process event");
    };
    *target = Target::Process(ProcessTarget {
        exe: FilePath::new("/usr/bin/true").unwrap(),
        argv: Argv::truncating(["x".repeat(4000), "y".repeat(4000)]),
        start: Start::default(),
    });
    journal.append(&big).unwrap();
    journal.append(&event(3)).unwrap();
    journal.close().unwrap();

    assert_eq!(segment_files(&dir).len(), 3);
    assert_eq!(read_events(&dir)[1].1, big);
}

#[test]
fn reopening_continues_the_chain() {
    let (_tmp, dir) = journal_dir();
    let mut journal = open(&dir, small_segments());
    for n in 0..50 {
        journal.append(&event(n)).unwrap();
    }
    journal.close().unwrap();

    let mut journal = open(&dir, small_segments());
    assert_eq!(journal.append(&event(50)).unwrap(), 51);
    journal.close().unwrap();

    let read = read_events(&dir);
    assert_eq!(read.len(), 51);
    assert_eq!(read.last().unwrap().0, 51);
}

#[test]
fn reopening_an_empty_journal_keeps_its_first_segment() {
    let (_tmp, dir) = journal_dir();
    open(&dir, JournalConfig::default()).close().unwrap();
    let mut journal = open(&dir, JournalConfig::default());
    assert_eq!(journal.append(&event(0)).unwrap(), 1);
    journal.close().unwrap();
    assert_eq!(segment_files(&dir).len(), 1);
}

#[test]
fn fsync_happens_after_max_records() {
    let (_tmp, dir) = journal_dir();
    let config = JournalConfig {
        fsync: FsyncPolicy {
            max_records: NonZeroU32::new(3).unwrap(),
            max_delay: Duration::from_secs(3600),
        },
        ..JournalConfig::default()
    };
    let mut journal = open(&dir, config);
    journal.append(&event(0)).unwrap();
    journal.append(&event(1)).unwrap();
    assert_eq!(journal.unsynced(), 2);
    journal.append(&event(2)).unwrap();
    assert_eq!(journal.unsynced(), 0);
}

#[test]
fn fsync_happens_after_max_delay_even_without_new_records() {
    let (_tmp, dir) = journal_dir();
    let config = JournalConfig {
        fsync: FsyncPolicy {
            max_records: NonZeroU32::new(1000).unwrap(),
            // Long enough for a slow machine to get to the end of the first checks.
            max_delay: Duration::from_secs(1),
        },
        ..JournalConfig::default()
    };
    let mut journal = open(&dir, config);
    journal.append(&event(0)).unwrap();
    assert!(!journal.sync_if_due().unwrap());
    assert_eq!(journal.unsynced(), 1);
    std::thread::sleep(Duration::from_millis(1100));
    assert!(journal.sync_if_due().unwrap());
    assert_eq!(journal.unsynced(), 0);
}

#[test]
fn default_policy_is_1000_records_or_1_second_and_64_mib_segments() {
    let config = JournalConfig::default();
    assert_eq!(config.max_segment_bytes, 64 * 1024 * 1024);
    assert_eq!(config.fsync.max_records.get(), 1000);
    assert_eq!(config.fsync.max_delay, Duration::from_secs(1));
}

#[cfg(windows)]
#[test]
fn a_directory_others_can_read_is_refused() {
    let (_guard, dir) = journal_dir();
    fs::create_dir(&dir).unwrap();
    let done = std::process::Command::new("icacls")
        .arg(&dir)
        .args(["/grant", "*S-1-5-32-545:R"])
        .output()
        .unwrap();
    assert!(done.status.success());
    let refused = Journal::open(&dir, JournalConfig::default());
    assert!(
        matches!(&refused, Err(JournalError::OpenToOthers { who, .. }) if who == "S-1-5-32-545"),
        "{refused:?}"
    );
}

#[cfg(unix)]
#[test]
fn a_directory_others_can_access_is_refused() {
    let (_tmp, dir) = journal_dir();
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(matches!(
        Journal::open(&dir, JournalConfig::default()),
        Err(JournalError::InsecureDirectory { mode: 0o750, .. })
    ));
}

#[cfg(unix)]
#[test]
fn a_symbolic_link_is_refused_as_journal_directory() {
    let (tmp, dir) = journal_dir();
    let real = tmp.path().join("elsewhere");
    fs::create_dir(&real).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&real, &dir).unwrap();
    assert!(matches!(
        Journal::open(&dir, JournalConfig::default()),
        Err(JournalError::NotRegular { .. })
    ));
}

#[test]
fn a_segment_size_below_4_kib_is_refused() {
    let (_tmp, dir) = journal_dir();
    let config = JournalConfig {
        max_segment_bytes: 1024,
        ..JournalConfig::default()
    };
    assert!(matches!(
        Journal::open(&dir, config),
        Err(JournalError::InvalidConfig(_))
    ));
    assert!(
        !dir.exists(),
        "nothing is created for an invalid configuration"
    );
}

#[test]
fn the_journal_counts_its_segments_without_listing_them() {
    let (_tmp, dir) = journal_dir();
    let mut journal = open(&dir, small_segments());
    assert_eq!(journal.segments(), 1);
    for n in 0..100 {
        journal.append(&event(n)).unwrap();
        assert_eq!(
            journal.segments(),
            segment_files(&dir).len(),
            "after event {n}"
        );
    }
    assert!(journal.segments() > 3, "the test needs rotations");
    let written = journal.segments();
    journal.close().unwrap();
    let journal = open(&dir, small_segments());
    assert_eq!(journal.segments(), written);
}
