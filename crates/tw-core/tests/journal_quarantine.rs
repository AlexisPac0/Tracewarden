//! Tampering found by `open` in the newest segment: the evidence is moved to quarantine and a new
//! chain starts with a restart record that remembers the old one.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use tw_core::journal::{
    self, Anchor, BreakReason, Digest, Entry, HeaderFault, Journal, JournalConfig, RECORD_OVERHEAD,
    SEGMENT_HEADER_LEN, Verification,
};
use tw_schema::{
    Action, Argv, Body, Event, EventId, FilePath, Hostname, Process, ProcessTarget, Source, Start,
    Target, Timestamp,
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

fn config(max_segment_bytes: u64) -> JournalConfig {
    JournalConfig {
        max_segment_bytes,
        ..JournalConfig::default()
    }
}

fn journal_with(count: usize, max_segment_bytes: u64) -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    let (mut journal, _report) = Journal::open(&dir, config(max_segment_bytes)).unwrap();
    for n in 0..count {
        journal.append(&event(n)).unwrap();
    }
    journal.close().unwrap();
    (tmp, dir)
}

fn segments(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "twj"))
        .collect();
    files.sort();
    files
}

fn record_ranges(bytes: &[u8]) -> Vec<std::ops::Range<usize>> {
    let mut ranges = Vec::new();
    let mut offset = SEGMENT_HEADER_LEN;
    while offset < bytes.len() {
        let len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        let end = offset + RECORD_OVERHEAD + len;
        ranges.push(offset..end);
        offset = end;
    }
    ranges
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

/// Flips a byte inside the event JSON of the last record of a one-segment journal, and returns
/// the tampered bytes and the anchor of the record before it.
fn tamper_last_record(dir: &Path) -> (Vec<u8>, Anchor) {
    let path = &segments(dir)[0];
    let mut bytes = fs::read(path).unwrap();
    let ranges = record_ranges(&bytes);
    let before_last = &ranges[ranges.len() - 2];
    let hash: [u8; 32] = bytes[before_last.end - 32..before_last.end]
        .try_into()
        .unwrap();
    let anchor = Anchor {
        seq: ranges.len() as u64 - 1,
        hash: Digest::from_bytes(hash),
    };
    bytes[ranges[ranges.len() - 1].start + 60] ^= 0x01;
    fs::write(path, &bytes).unwrap();
    (bytes, anchor)
}

#[test]
fn a_tampered_newest_segment_is_quarantined_and_a_new_chain_starts() {
    let (_tmp, dir) = journal_with(10, 64 * 1024);
    let (tampered_bytes, last_valid) = tamper_last_record(&dir);
    let old_name = segments(&dir)[0].file_name().unwrap().to_owned();

    let (mut journal, report) = Journal::open(&dir, config(64 * 1024)).unwrap();
    assert!(!report.is_clean());
    assert!(report.crashes.is_empty());
    let tampering = report.tampered.unwrap();
    assert_eq!(tampering.found.reason, BreakReason::Modified);
    assert_eq!(tampering.found.seq, Some(10));
    assert_eq!(tampering.last_valid, Some(last_valid));

    // The evidence is kept as found, in a private directory.
    assert_eq!(
        tampering.quarantine.parent().unwrap(),
        dir.join("quarantine")
    );
    assert_private(&dir.join("quarantine"));
    assert_private(&tampering.quarantine);
    assert_eq!(
        fs::read(tampering.quarantine.join(&old_name)).unwrap(),
        tampered_bytes
    );

    // The new chain starts at genesis and its first record tells what happened.
    assert_eq!(segments(&dir).len(), 1);
    assert_eq!(journal.segments(), 1);
    assert_eq!(journal.append(&event(0)).unwrap(), 2);
    journal.close().unwrap();
    let entries: Vec<Entry> = journal::read(&dir).unwrap().map(Result::unwrap).collect();
    assert_eq!(entries.len(), 2);
    let Entry::Restart { seq: 1, restart } = &entries[0] else {
        panic!(
            "the new chain must start with a restart record: {:?}",
            entries[0]
        );
    };
    let quarantine_name = tampering.quarantine.strip_prefix(&dir).unwrap();
    assert_eq!(Path::new(&restart.quarantine), quarantine_name);
    assert_eq!(restart.last_valid, Some(last_valid));
    assert_eq!(restart.reason, tampering.found.to_string());
    assert!(matches!(entries[1], Entry::Event { seq: 2, .. }));

    let Verification::Intact(summary) = journal::verify(&dir).unwrap() else {
        panic!("the new chain must verify");
    };
    assert_eq!(summary.records, 2);
}

#[test]
fn a_forged_newest_header_is_quarantined_with_no_valid_record() {
    let (_tmp, dir) = journal_with(200, 4096);
    let files = segments(&dir);
    let newest = files.last().unwrap();
    let mut bytes = fs::read(newest).unwrap();
    bytes[0] = b'X';
    fs::write(newest, &bytes).unwrap();

    let (_journal, report) = Journal::open(&dir, config(4096)).unwrap();
    let tampering = report.tampered.unwrap();
    assert_eq!(
        tampering.found.reason,
        BreakReason::BadHeader(HeaderFault::Magic)
    );
    assert_eq!(tampering.last_valid, None);
    // Every segment moves, not only the broken one: the old chain stays whole in one place.
    let mut quarantined: Vec<_> = fs::read_dir(&tampering.quarantine)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    quarantined.sort();
    let expected: Vec<_> = files
        .iter()
        .map(|p| p.file_name().unwrap().to_owned())
        .collect();
    assert_eq!(quarantined, expected);
}

#[test]
fn each_quarantine_gets_its_own_directory() {
    let (_tmp, dir) = journal_with(10, 64 * 1024);
    tamper_last_record(&dir);
    let (journal, first) = Journal::open(&dir, config(64 * 1024)).unwrap();
    drop(journal);

    // Tamper with the restart record of the new chain.
    let path = &segments(&dir)[0];
    let mut bytes = fs::read(path).unwrap();
    bytes[SEGMENT_HEADER_LEN + 60] ^= 0x01;
    fs::write(path, &bytes).unwrap();
    let (_journal, second) = Journal::open(&dir, config(64 * 1024)).unwrap();

    let (first, second) = (first.tampered.unwrap(), second.tampered.unwrap());
    assert_ne!(first.quarantine, second.quarantine);
    assert!(first.quarantine.is_dir() && second.quarantine.is_dir());
}

#[cfg(unix)]
#[test]
fn an_insecure_quarantine_directory_is_refused_and_nothing_moves() {
    let (_tmp, dir) = journal_with(10, 64 * 1024);
    tamper_last_record(&dir);
    let quarantine = dir.join("quarantine");
    fs::create_dir(&quarantine).unwrap();
    fs::set_permissions(&quarantine, fs::Permissions::from_mode(0o755)).unwrap();

    assert!(matches!(
        Journal::open(&dir, config(64 * 1024)),
        Err(journal::JournalError::InsecureDirectory { .. })
    ));
    assert_eq!(segments(&dir).len(), 1);
    assert_eq!(fs::read_dir(&quarantine).unwrap().count(), 0);
}
