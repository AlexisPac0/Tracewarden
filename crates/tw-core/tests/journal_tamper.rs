//! `verify` detects every kind of tampering and names it.
//!
//! Each test builds a journal, edits its files the way an attacker would, and checks the first
//! break reported: where it is and why.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::fs;
use std::path::{Path, PathBuf};

use tw_core::journal::{
    self, BreakReason, Entry, HeaderFault, Journal, JournalConfig, JournalError, RECORD_OVERHEAD,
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

/// A closed journal of `count` events, with segments of `max_segment_bytes`.
fn journal_with(count: usize, max_segment_bytes: u64) -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    let config = JournalConfig {
        max_segment_bytes,
        ..JournalConfig::default()
    };
    let (mut journal, _report) = Journal::open(&dir, config).unwrap();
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

/// Byte ranges of the records in a segment file, read from their length fields.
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

fn broken(dir: &Path) -> journal::Break {
    match journal::verify(dir).unwrap() {
        Verification::Broken(broken) => broken,
        Verification::Intact(summary) => panic!("expected a break, journal verified: {summary:?}"),
    }
}

#[test]
fn an_untouched_journal_verifies() {
    let (_tmp, dir) = journal_with(200, 4096);
    let Verification::Intact(summary) = journal::verify(&dir).unwrap() else {
        panic!("an untouched journal must verify");
    };
    assert_eq!(summary.records, 200);
    assert_eq!(summary.segments, segments(&dir).len());
    assert_eq!(summary.first_seq, Some(1));
    assert_eq!(summary.last.map(|a| a.seq), Some(200));
}

#[test]
fn an_empty_journal_verifies() {
    let (_tmp, dir) = journal_with(0, 4096);
    let Verification::Intact(summary) = journal::verify(&dir).unwrap() else {
        panic!("an empty journal must verify");
    };
    assert_eq!(summary.records, 0);
    assert_eq!(summary.last, None);
}

#[test]
fn one_modified_byte_in_a_middle_record_is_detected() {
    let (_tmp, dir) = journal_with(10, 64 * 1024);
    let path = &segments(&dir)[0];
    let mut bytes = fs::read(path).unwrap();
    let fifth = record_ranges(&bytes)[4].clone();
    // A byte inside the event JSON, as a hand edit would change it.
    bytes[fifth.start + 60] ^= 0x01;
    fs::write(path, &bytes).unwrap();

    let found = broken(&dir);
    assert_eq!(found.reason, BreakReason::Modified);
    assert_eq!(found.seq, Some(5));
    assert_eq!(found.offset, fifth.start as u64);
    assert_eq!(&found.segment, path);
}

#[test]
fn a_deleted_record_is_detected_as_missing() {
    let (_tmp, dir) = journal_with(10, 64 * 1024);
    let path = &segments(&dir)[0];
    let mut bytes = fs::read(path).unwrap();
    let fifth = record_ranges(&bytes)[4].clone();
    bytes.drain(fifth.clone());
    fs::write(path, &bytes).unwrap();

    let found = broken(&dir);
    assert_eq!(
        found.reason,
        BreakReason::Missing {
            expected: 5,
            found: 6
        }
    );
    assert_eq!(found.offset, fifth.start as u64);
}

#[test]
fn two_swapped_records_are_detected_as_reordered() {
    let (_tmp, dir) = journal_with(10, 64 * 1024);
    let path = &segments(&dir)[0];
    let bytes = fs::read(path).unwrap();
    let ranges = record_ranges(&bytes);
    let (fifth, sixth) = (ranges[4].clone(), ranges[5].clone());
    let mut swapped = bytes[..fifth.start].to_vec();
    swapped.extend_from_slice(&bytes[sixth.clone()]);
    swapped.extend_from_slice(&bytes[fifth.clone()]);
    swapped.extend_from_slice(&bytes[sixth.end..]);
    fs::write(path, &swapped).unwrap();

    let found = broken(&dir);
    assert_eq!(
        found.reason,
        BreakReason::Reordered {
            expected: 5,
            found: 6
        }
    );
    assert_eq!(found.offset, fifth.start as u64);
}

#[test]
fn a_replayed_record_is_detected_as_reordered() {
    let (_tmp, dir) = journal_with(10, 64 * 1024);
    let path = &segments(&dir)[0];
    let mut bytes = fs::read(path).unwrap();
    let fifth = record_ranges(&bytes)[4].clone();
    let copy = bytes[fifth.clone()].to_vec();
    bytes.splice(fifth.end..fifth.end, copy);
    fs::write(path, &bytes).unwrap();

    let found = broken(&dir);
    assert_eq!(
        found.reason,
        BreakReason::Reordered {
            expected: 6,
            found: 5
        }
    );
    assert_eq!(found.offset, fifth.end as u64);
}

#[test]
fn a_deleted_middle_segment_is_detected() {
    let (_tmp, dir) = journal_with(200, 4096);
    let files = segments(&dir);
    assert!(files.len() >= 4);
    let first_seq = |p: &Path| -> u64 { p.file_stem().unwrap().to_str().unwrap().parse().unwrap() };
    fs::remove_file(&files[1]).unwrap();

    let found = broken(&dir);
    assert_eq!(
        found.reason,
        BreakReason::MissingSegment {
            expected: first_seq(&files[1]),
            found: first_seq(&files[2]),
        }
    );
    assert_eq!(found.segment, files[2]);
    assert_eq!(found.offset, 0);
}

#[test]
fn a_forged_previous_hash_in_a_header_is_detected() {
    let (_tmp, dir) = journal_with(200, 4096);
    let target = segments(&dir)[2].clone();
    let mut bytes = fs::read(&target).unwrap();
    bytes[40] ^= 0xff; // inside prev_hash (bytes 24..56)
    fs::write(&target, &bytes).unwrap();

    let found = broken(&dir);
    assert_eq!(
        found.reason,
        BreakReason::BadHeader(HeaderFault::PrevHashMismatch)
    );
    assert_eq!(found.segment, target);
    assert_eq!(found.offset, 0);
}

#[test]
fn a_backdated_header_is_detected() {
    // Retention trusts `created_at`: changing it must break the chain.
    let (_tmp, dir) = journal_with(200, 4096);
    let target = segments(&dir)[2].clone();
    let mut bytes = fs::read(&target).unwrap();
    let created_at = i64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let a_year_earlier = created_at - 365 * 24 * 3600 * 1_000_000_000;
    bytes[16..24].copy_from_slice(&a_year_earlier.to_le_bytes());
    fs::write(&target, &bytes).unwrap();

    let found = broken(&dir);
    assert_eq!(
        found.reason,
        BreakReason::BadHeader(HeaderFault::HashMismatch)
    );
    assert_eq!(found.segment, target);
}

#[test]
fn a_header_with_bad_magic_is_detected() {
    let (_tmp, dir) = journal_with(200, 4096);
    let target = segments(&dir)[1].clone();
    let mut bytes = fs::read(&target).unwrap();
    bytes[0] = b'X';
    fs::write(&target, &bytes).unwrap();
    assert_eq!(
        broken(&dir).reason,
        BreakReason::BadHeader(HeaderFault::Magic)
    );
}

#[test]
fn deleted_oldest_segments_are_detected() {
    let (_tmp, dir) = journal_with(200, 4096);
    let files = segments(&dir);
    fs::remove_file(&files[0]).unwrap();
    fs::remove_file(&files[1]).unwrap();
    let first: u64 = files[2]
        .file_stem()
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();

    let found = broken(&dir);
    assert_eq!(
        found.reason,
        BreakReason::OldestSegmentsMissing {
            expected_first: 1,
            found_first: first,
        }
    );
    assert_eq!(found.segment, files[2]);
}

#[test]
fn an_oversized_length_is_refused_before_reading_the_payload() {
    let (_tmp, dir) = journal_with(10, 64 * 1024);
    let path = &segments(&dir)[0];
    let mut bytes = fs::read(path).unwrap();
    let third = record_ranges(&bytes)[2].clone();
    bytes[third.start..third.start + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    fs::write(path, &bytes).unwrap();

    let found = broken(&dir);
    assert_eq!(
        found.reason,
        BreakReason::Oversized {
            len: u64::from(u32::MAX)
        }
    );
    assert_eq!(found.seq, Some(3));
}

#[test]
fn a_record_cut_short_before_the_last_segment_is_detected() {
    let (_tmp, dir) = journal_with(200, 4096);
    let first = segments(&dir)[0].clone();
    let len = fs::metadata(&first).unwrap().len();
    fs::OpenOptions::new()
        .write(true)
        .open(&first)
        .unwrap()
        .set_len(len - 10)
        .unwrap();
    assert_eq!(broken(&dir).reason, BreakReason::Truncated);
}

#[test]
fn reading_stops_at_the_first_break() {
    let (_tmp, dir) = journal_with(10, 64 * 1024);
    let path = &segments(&dir)[0];
    let mut bytes = fs::read(path).unwrap();
    let fifth = record_ranges(&bytes)[4].clone();
    bytes[fifth.start + 60] ^= 0x01;
    fs::write(path, &bytes).unwrap();

    let entries: Vec<_> = journal::read(&dir).unwrap().collect();
    assert_eq!(entries.len(), 5, "four good entries, then the error");
    assert!(
        entries[..4]
            .iter()
            .all(|e| matches!(e, Ok(Entry::Event { .. })))
    );
    assert!(matches!(
        &entries[4],
        Err(JournalError::Broken(b)) if b.reason == BreakReason::Modified
    ));
}

#[test]
fn a_renamed_segment_is_detected() {
    // The name of the last, empty segment tells `open` the next sequence number, so names
    // must match the records they hold.
    let (_tmp, dir) = journal_with(200, 4096);
    let files = segments(&dir);
    let last = files.last().unwrap();
    let first: u64 = last.file_stem().unwrap().to_str().unwrap().parse().unwrap();
    let renamed = dir.join(format!("{:020}.twj", first + 1000));
    fs::rename(last, &renamed).unwrap();

    let found = broken(&dir);
    assert_eq!(
        found.reason,
        BreakReason::MisnamedSegment {
            name_seq: first + 1000,
            first_seq: first,
        }
    );
    assert_eq!(found.segment, renamed);
}
