//! A power cut leaves a torn end in the last segment: `open` cuts it and reports a crash.
//!
//! Only two shapes count as torn, because only they come from a power cut: a last record whose
//! declared length runs past the end of the file, and a file that ends in zeros starting inside
//! the first record that fails. A complete last record with non-zero content and a wrong hash
//! is tampering.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use tw_core::journal::{
    self, BreakReason, Entry, Journal, JournalConfig, RECORD_OVERHEAD, SEGMENT_HEADER_LEN,
    Verification,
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

fn last_record_range(bytes: &[u8]) -> std::ops::Range<usize> {
    let mut offset = SEGMENT_HEADER_LEN;
    let mut last = offset..offset;
    while offset < bytes.len() {
        let len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        last = offset..offset + RECORD_OVERHEAD + len;
        offset = last.end;
    }
    last
}

fn seqs(dir: &Path) -> Vec<u64> {
    journal::read(dir)
        .unwrap()
        .map(|entry| match entry.unwrap() {
            Entry::Event { seq, .. } => seq,
            other => panic!("unexpected entry {other:?}"),
        })
        .collect()
}

fn intact(dir: &Path) -> journal::Summary {
    match journal::verify(dir).unwrap() {
        Verification::Intact(summary) => summary,
        Verification::Broken(broken) => panic!("expected an intact journal: {broken}"),
    }
}

/// Opens the journal, expecting exactly one crash repair, and returns it.
fn open_expecting_crash(dir: &Path) -> (Journal, journal::CrashRepair) {
    let (journal, report) = Journal::open(dir, config(64 * 1024)).unwrap();
    assert_eq!(report.crashes.len(), 1, "{report:?}");
    assert!(!report.is_clean());
    (journal, report.crashes[0].clone())
}

#[test]
fn an_incomplete_last_record_is_a_crash_and_is_cut() {
    let (_tmp, dir) = journal_with(10, 64 * 1024);
    let path = segments(&dir)[0].clone();
    let bytes = fs::read(&path).unwrap();
    let last = last_record_range(&bytes);
    // The power went out after part of the record reached the disk.
    let cut_at = last.start + 30;
    fs::write(&path, &bytes[..cut_at]).unwrap();

    // Before repair, verify reports the torn tail but no break.
    let summary = intact(&dir);
    assert_eq!(summary.records, 9);
    let torn = summary.torn_tail.unwrap();
    assert_eq!((torn.offset, torn.len), (last.start as u64, 30));

    let (mut journal, crash) = open_expecting_crash(&dir);
    assert_eq!(crash.segment, path);
    assert_eq!(crash.offset, last.start as u64);
    assert_eq!(crash.bytes_removed, 30);
    assert!(!crash.segment_removed);
    assert_eq!(fs::metadata(&path).unwrap().len(), last.start as u64);

    // The chain continues after the last complete record.
    assert_eq!(journal.append(&event(99)).unwrap(), 10);
    journal.close().unwrap();
    assert_eq!(seqs(&dir), (1..=10).collect::<Vec<_>>());
    assert_eq!(intact(&dir).torn_tail, None);
}

#[test]
fn a_last_record_ending_in_zeros_is_a_crash() {
    let (_tmp, dir) = journal_with(10, 64 * 1024);
    let path = segments(&dir)[0].clone();
    let mut bytes = fs::read(&path).unwrap();
    let last = last_record_range(&bytes);
    // The file size reached the disk but the end of the data did not.
    for byte in &mut bytes[last.start + 50..] {
        *byte = 0;
    }
    fs::write(&path, &bytes).unwrap();

    let (journal, crash) = open_expecting_crash(&dir);
    assert_eq!(crash.offset, last.start as u64);
    drop(journal);
    assert_eq!(seqs(&dir), (1..=9).collect::<Vec<_>>());
}

#[test]
fn zeros_after_the_last_record_are_a_crash_that_loses_nothing() {
    let (_tmp, dir) = journal_with(10, 64 * 1024);
    let path = segments(&dir)[0].clone();
    let len = fs::metadata(&path).unwrap().len();
    OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(&[0_u8; 4096])
        .unwrap();

    let (journal, crash) = open_expecting_crash(&dir);
    assert_eq!((crash.offset, crash.bytes_removed), (len, 4096));
    drop(journal);
    assert_eq!(seqs(&dir), (1..=10).collect::<Vec<_>>());
}

#[test]
fn a_complete_last_record_with_a_wrong_hash_is_tampering_not_a_crash() {
    let (_tmp, dir) = journal_with(10, 64 * 1024);
    let path = segments(&dir)[0].clone();
    let mut bytes = fs::read(&path).unwrap();
    let last = last_record_range(&bytes);
    bytes[last.start + 60] ^= 0x01; // non-zero content, complete record
    fs::write(&path, &bytes).unwrap();

    match journal::verify(&dir).unwrap() {
        Verification::Broken(broken) => {
            assert_eq!(broken.reason, BreakReason::Modified);
            assert_eq!(broken.seq, Some(10));
        }
        Verification::Intact(summary) => panic!("tampering reported as intact: {summary:?}"),
    }
    let before = fs::read(&path).unwrap();
    let (_journal, report) = Journal::open(&dir, config(64 * 1024)).unwrap();
    assert!(
        report.crashes.is_empty(),
        "tampering must not be repaired as a crash"
    );
    let tampering = report.tampered.unwrap();
    assert_eq!(tampering.found.reason, BreakReason::Modified);
    assert_eq!(
        fs::read(tampering.quarantine.join(path.file_name().unwrap())).unwrap(),
        before,
        "tampered data must be kept as found, not cut"
    );
}

#[test]
fn an_oversized_length_at_the_end_is_tampering_even_if_it_runs_past_the_file() {
    // A power cut writes a real length; one above the maximum was forged.
    let (_tmp, dir) = journal_with(10, 64 * 1024);
    let path = segments(&dir)[0].clone();
    let mut bytes = fs::read(&path).unwrap();
    let last = last_record_range(&bytes);
    bytes[last.start..last.start + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    fs::write(&path, &bytes).unwrap();

    assert!(matches!(
        journal::verify(&dir).unwrap(),
        Verification::Broken(b) if matches!(b.reason, BreakReason::Oversized { .. })
    ));
}

#[test]
fn a_torn_header_removes_the_new_segment_and_continues_in_the_previous_one() {
    let (_tmp, dir) = journal_with(200, 4096);
    let files = segments(&dir);
    let last = files.last().unwrap().clone();
    let records_in_last = {
        let all = seqs(&dir);
        let first: u64 = last.file_stem().unwrap().to_str().unwrap().parse().unwrap();
        all.iter().filter(|&&s| s >= first).count()
    };
    // A crash during rotation: the new segment holds only part of its header.
    fs::write(&last, b"TWJOUR").unwrap();

    let (mut journal, crash) = open_expecting_crash(&dir);
    assert!(crash.segment_removed);
    assert_eq!(crash.segment, last);
    assert!(!last.exists());
    assert_eq!(journal.segments(), files.len() - 1);
    let next = journal.append(&event(0)).unwrap();
    journal.close().unwrap();
    assert_eq!(next, 200 - records_in_last as u64 + 1);
    intact(&dir);
}

#[test]
fn a_zero_filled_header_is_a_torn_header() {
    let (_tmp, dir) = journal_with(200, 4096);
    let last = segments(&dir).last().unwrap().clone();
    fs::write(&last, [0_u8; SEGMENT_HEADER_LEN]).unwrap();
    let (_journal, crash) = open_expecting_crash(&dir);
    assert!(crash.segment_removed);
}

#[test]
fn a_torn_tail_before_the_last_segment_is_tampering() {
    let (_tmp, dir) = journal_with(200, 4096);
    let first = segments(&dir)[0].clone();
    let len = fs::metadata(&first).unwrap().len();
    OpenOptions::new()
        .write(true)
        .open(&first)
        .unwrap()
        .set_len(len - 10)
        .unwrap();
    assert!(matches!(
        journal::verify(&dir).unwrap(),
        Verification::Broken(b) if b.reason == BreakReason::Truncated
    ));
    // `open` reads only the newest segment, so it neither repairs nor notices this: only
    // `verify` walks the older ones.
    let (_journal, report) = Journal::open(&dir, config(4096)).unwrap();
    assert!(report.is_clean());
}

#[test]
fn a_hash_ending_in_a_few_zeros_is_still_tampering() {
    // Only a zero run covering the whole stored hash looks like a power cut; a hash that
    // happens to end in zero bytes must not turn an edit into a "crash".
    let (_tmp, dir) = journal_with(10, 64 * 1024);
    let path = segments(&dir)[0].clone();
    let mut bytes = fs::read(&path).unwrap();
    let end = bytes.len();
    bytes[end - 4..].fill(0);
    fs::write(&path, &bytes).unwrap();

    assert!(matches!(
        journal::verify(&dir).unwrap(),
        Verification::Broken(b) if b.reason == BreakReason::Modified && b.seq == Some(10)
    ));
    let (_journal, report) = Journal::open(&dir, config(64 * 1024)).unwrap();
    assert!(report.crashes.is_empty());
    assert!(report.tampered.is_some());
}
