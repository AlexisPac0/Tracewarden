//! A journal written by an older build stays valid: its chain verifies, every event reads back,
//! and appending continues the chain. The fixture was written by the last `tw.event/1` build
//! (see `tests/fixtures/journal-v1/README.md`); it guards every later change to the schema or
//! the journal format.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use tw_core::journal::{self, Anchor, Digest, Entry, Journal, JournalConfig, Verification};
use tw_schema::{Event, EventId};

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/journal-v1");

/// A private copy of the fixture journal, as `tw-core` would find it on disk.
fn copy_of_fixture() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    fs::create_dir(&dir).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    for segment in fs::read_dir(Path::new(FIXTURE).join("journal")).unwrap() {
        let segment = segment.unwrap().path();
        let copy = dir.join(segment.file_name().unwrap());
        fs::copy(&segment, &copy).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o600)).unwrap();
    }
    (tmp, dir)
}

/// The newest record of the fixture, from `head.txt`.
fn fixture_head() -> Anchor {
    let text = fs::read_to_string(Path::new(FIXTURE).join("head.txt")).unwrap();
    let (seq, hex) = text.trim().split_once(' ').unwrap();
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    Anchor {
        seq: seq.parse().unwrap(),
        hash: Digest::from_bytes(bytes.try_into().unwrap()),
    }
}

/// The fixture's events, decoded from the JSON the older build wrote.
fn fixture_events() -> Vec<Event> {
    fs::read_to_string(Path::new(FIXTURE).join("events.jsonl"))
        .unwrap()
        .lines()
        .map(|line| Event::from_json(line.as_bytes()).unwrap())
        .collect()
}

fn entries(dir: &Path) -> Vec<Entry> {
    journal::read(dir).unwrap().map(Result::unwrap).collect()
}

fn events(entries: &[Entry]) -> Vec<Event> {
    entries
        .iter()
        .filter_map(|entry| match entry {
            Entry::Event { event, .. } => {
                let event: &Event = event;
                Some(event.clone())
            }
            _ => None,
        })
        .collect()
}

fn assert_intact(verification: Verification) -> journal::Summary {
    match verification {
        Verification::Intact(summary) => summary,
        Verification::Broken(broken) => panic!("the old journal no longer verifies: {broken:?}"),
    }
}

#[test]
fn an_old_journal_verifies_whole() {
    let (_tmp, dir) = copy_of_fixture();
    let summary = assert_intact(journal::verify(&dir).unwrap());
    assert_eq!(summary.segments, 4);
    assert_eq!(summary.records, 23);
    assert_eq!(summary.first_seq, Some(4));
    assert_eq!(summary.last, Some(fixture_head()));
    assert_intact(journal::verify_against(&dir, &fixture_head()).unwrap());
}

#[test]
fn every_event_of_an_old_journal_reads_back() {
    let (_tmp, dir) = copy_of_fixture();
    let entries = entries(&dir);
    // Record 4 is the event that started the second segment; retention then removed the first
    // segment, records 1 to 3, and wrote a marker.
    assert!(matches!(entries[0], Entry::Event { seq: 4, .. }));
    assert!(matches!(
        entries[1],
        Entry::Prune { seq: 5, removed_through } if removed_through.seq == 3
    ));
    let expected = fixture_events();
    assert_eq!(expected.len(), 22);
    assert_eq!(events(&entries), expected);
}

#[test]
fn appending_to_an_old_journal_continues_its_chain() {
    let (_tmp, dir) = copy_of_fixture();
    let before: Vec<(PathBuf, Vec<u8>)> = segments(&dir)
        .into_iter()
        .map(|path| (path.clone(), fs::read(&path).unwrap()))
        .collect();

    // No retention: the fixture's segments are old, and pruning them is not what is tested.
    let config = JournalConfig {
        retention: None,
        ..JournalConfig::default()
    };
    let (mut journal, report) = Journal::open(&dir, config).unwrap();
    assert!(report.is_clean(), "{report:?}");
    let mut new = fixture_events().pop().unwrap();
    new.id = EventId::generate();
    journal.append(&new).unwrap();
    journal.close().unwrap();

    // The older records were not rewritten: only the last segment grew.
    let (last, older) = before.split_last().unwrap();
    for (path, bytes) in older {
        assert_eq!(
            &fs::read(path).unwrap(),
            bytes,
            "{} changed",
            path.display()
        );
    }
    assert!(fs::read(&last.0).unwrap().starts_with(&last.1));

    let summary = assert_intact(journal::verify_against(&dir, &fixture_head()).unwrap());
    assert_eq!(summary.records, 24);
    let mut expected = fixture_events();
    expected.push(new);
    assert_eq!(events(&entries(&dir)), expected);
}

fn segments(dir: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    paths.sort();
    paths
}
