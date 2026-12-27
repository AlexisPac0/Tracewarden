//! Retention: whole oldest segments are removed behind a prune marker, and the journal still
//! verifies; removing more than a marker allows is detected.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tw_core::journal::{
    self, Anchor, BreakReason, Digest, Entry, Journal, JournalConfig, Verification,
};
use tw_schema::{
    Action, Argv, Body, Event, EventId, FilePath, Hostname, Process, ProcessTarget, Source, Start,
    Target, Timestamp,
};

const DAY: Duration = Duration::from_secs(24 * 3600);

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

fn config(retention: Option<Duration>) -> JournalConfig {
    JournalConfig {
        max_segment_bytes: 4096,
        retention,
        ..JournalConfig::default()
    }
}

/// A journal of 200 events over many small segments, with retention of one day.
fn journal_dir() -> (tempfile::TempDir, PathBuf, Journal) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    let (mut journal, _report) = Journal::open(&dir, config(Some(DAY))).unwrap();
    for n in 0..200 {
        journal.append(&event(n)).unwrap();
    }
    (tmp, dir, journal)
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

fn first_seq(path: &Path) -> u64 {
    path.file_stem().unwrap().to_str().unwrap().parse().unwrap()
}

fn created_at(path: &Path) -> i128 {
    let bytes = fs::read(path).unwrap();
    i128::from(i64::from_le_bytes(bytes[16..24].try_into().unwrap()))
}

fn header_prev(path: &Path) -> Digest {
    let bytes = fs::read(path).unwrap();
    Digest::from_bytes(bytes[24..56].try_into().unwrap())
}

/// A time at which the segments before `files[keep_from]` have expired under one day of
/// retention, and returns how many segments that is by the retention rule: a segment expires
/// once the next one was created longer ago than the window.
fn time_expiring_before(files: &[PathBuf], keep_from: usize) -> (Timestamp, usize) {
    let now = created_at(&files[keep_from]) + i128::from(DAY.as_secs()) * 1_000_000_000 + 1;
    let cutoff = now - i128::from(DAY.as_secs()) * 1_000_000_000;
    let expired = files[1..]
        .iter()
        .take_while(|next| created_at(next) < cutoff)
        .count()
        .min(files.len() - 1);
    (Timestamp::from_unix_nanos(now).unwrap(), expired)
}

fn intact(dir: &Path) -> journal::Summary {
    match journal::verify(dir).unwrap() {
        Verification::Intact(summary) => summary,
        Verification::Broken(broken) => panic!("expected an intact journal: {broken}"),
    }
}

#[test]
fn expired_segments_are_removed_behind_a_marker_and_the_journal_verifies() {
    let (_tmp, dir, mut journal) = journal_dir();
    let files = segments(&dir);
    assert!(files.len() > 5);
    let (now, expired) = time_expiring_before(&files, 3);
    assert!(expired >= 3, "segments 0 to 2 at least must have expired");

    let pruned = journal.prune_at(now).unwrap();
    let first_kept = &files[expired];
    let through = Anchor {
        seq: first_seq(first_kept) - 1,
        hash: header_prev(first_kept),
    };
    assert_eq!(pruned.segments, expired);
    assert_eq!(pruned.through, Some(through));
    // Writing the marker may have rotated into one more segment.
    assert_eq!(segments(&dir)[..files.len() - expired], files[expired..]);

    // The chain continues, and the marker is in it.
    assert_eq!(journal.append(&event(200)).unwrap(), 202);
    journal.close().unwrap();
    let summary = intact(&dir);
    assert_eq!(summary.first_seq, Some(through.seq + 1));
    assert_eq!(summary.last.unwrap().seq, 202);
    let entries: Vec<Entry> = journal::read(&dir).unwrap().map(Result::unwrap).collect();
    assert!(matches!(
        entries[entries.len() - 2],
        Entry::Prune { seq: 201, removed_through } if removed_through == through
    ));
}

#[test]
fn segments_inside_the_window_are_kept_and_no_marker_is_written() {
    let (_tmp, dir, mut journal) = journal_dir();
    let before = segments(&dir);
    let pruned = journal.prune().unwrap();
    assert_eq!(pruned.segments, 0);
    assert_eq!(pruned.through, None);
    assert_eq!(journal.append(&event(200)).unwrap(), 201);
    journal.close().unwrap();
    assert_eq!(segments(&dir)[..before.len()], before[..]);
}

#[test]
fn the_active_segment_is_never_removed() {
    let (_tmp, dir, mut journal) = journal_dir();
    let far_future = Timestamp::from_unix_nanos(i128::from(i64::MAX)).unwrap();
    let pruned = journal.prune_at(far_future).unwrap();
    assert!(pruned.segments > 0);
    journal.close().unwrap();
    let files = segments(&dir);
    // The active one, and a new one if writing the marker rotated.
    assert!(files.len() <= 2, "{files:?}");
    assert_eq!(intact(&dir).records, 201 - (first_seq(&files[0]) - 1));
}

#[test]
fn no_retention_keeps_everything() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    let (mut journal, _report) = Journal::open(&dir, config(None)).unwrap();
    for n in 0..200 {
        journal.append(&event(n)).unwrap();
    }
    let before = segments(&dir).len();
    let far_future = Timestamp::from_unix_nanos(i128::from(i64::MAX)).unwrap();
    assert_eq!(journal.prune_at(far_future).unwrap().segments, 0);
    assert_eq!(segments(&dir).len(), before);
}

#[test]
fn removing_more_than_the_marker_allows_is_detected() {
    let (_tmp, dir, mut journal) = journal_dir();
    let files = segments(&dir);
    let (now, expired) = time_expiring_before(&files, 3);
    let through = journal.prune_at(now).unwrap().through.unwrap();
    journal.close().unwrap();

    fs::remove_file(&files[expired]).unwrap();
    match journal::verify(&dir).unwrap() {
        Verification::Broken(broken) => assert_eq!(
            broken.reason,
            BreakReason::OldestSegmentsMissing {
                expected_first: through.seq + 1,
                found_first: first_seq(&files[expired + 1]),
            }
        ),
        Verification::Intact(summary) => panic!("extra deletion not detected: {summary:?}"),
    }
}

#[test]
fn a_crash_before_or_during_the_deletions_still_verifies() {
    let (tmp, dir, mut journal) = journal_dir();
    let files = segments(&dir);
    let (now, expired) = time_expiring_before(&files, 3);
    // Keep copies of the segments prune will delete.
    let saved = tmp.path().join("saved");
    fs::create_dir(&saved).unwrap();
    for file in &files[..expired] {
        fs::copy(file, saved.join(file.file_name().unwrap())).unwrap();
    }
    journal.prune_at(now).unwrap();
    journal.close().unwrap();

    // Deletion goes oldest first: a crash leaves the newest of them. Put them back one by one,
    // from the newest, and the journal verifies at every stage.
    for file in files[..expired].iter().rev() {
        fs::copy(saved.join(file.file_name().unwrap()), file).unwrap();
        let summary = intact(&dir);
        assert_eq!(summary.first_seq, Some(first_seq(file)));
    }
}

#[test]
fn open_prunes_expired_segments() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    let (mut journal, _report) = Journal::open(&dir, config(None)).unwrap();
    for n in 0..200 {
        journal.append(&event(n)).unwrap();
    }
    journal.close().unwrap();
    assert!(segments(&dir).len() > 3);

    // With a zero window, every segment followed by a newer one has expired.
    let (journal, report) = Journal::open(&dir, config(Some(Duration::ZERO))).unwrap();
    assert!(report.is_clean());
    drop(journal);
    assert!(segments(&dir).len() <= 2);
    intact(&dir);
}

#[test]
fn prune_if_due_runs_after_a_rotation() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    let (mut journal, _report) = Journal::open(&dir, config(Some(Duration::ZERO))).unwrap();
    assert!(journal.prune_if_due().unwrap().is_none(), "nothing due yet");
    let mut pruned = 0;
    for n in 0..200 {
        journal.append(&event(n)).unwrap();
        if let Some(report) = journal.prune_if_due().unwrap() {
            pruned += report.segments;
        }
    }
    journal.close().unwrap();
    assert!(pruned > 3);
    assert!(segments(&dir).len() <= 2);
    intact(&dir);
}

#[test]
fn default_retention_is_30_days() {
    assert_eq!(JournalConfig::default().retention, Some(30 * DAY));
}

#[test]
fn a_tampered_segment_is_never_pruned_away() {
    // Otherwise editing an old record and waiting for retention would erase the evidence
    // behind a marker that verifies.
    let (_tmp, dir, mut journal) = journal_dir();
    let files = segments(&dir);
    let (now, _expired) = time_expiring_before(&files, 3);
    let mut bytes = fs::read(&files[1]).unwrap();
    bytes[journal::SEGMENT_HEADER_LEN + 60] ^= 0x01;
    fs::write(&files[1], &bytes).unwrap();

    let pruned = journal.prune_at(now).unwrap();
    assert_eq!(pruned.segments, 0);
    assert_eq!(segments(&dir), files);
    journal.close().unwrap();
    assert!(matches!(
        journal::verify(&dir).unwrap(),
        Verification::Broken(b) if b.reason == BreakReason::Modified
    ));
}

#[test]
fn a_backdated_first_kept_header_does_not_extend_pruning() {
    // Expiry is read from the header of the segment after; its hash must still verify.
    let (_tmp, dir, mut journal) = journal_dir();
    let files = segments(&dir);
    let target = &files[1];
    let mut bytes = fs::read(target).unwrap();
    let created = i64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let year: i64 = 365 * 24 * 3600 * 1_000_000_000;
    bytes[16..24].copy_from_slice(&(created - year).to_le_bytes());
    fs::write(target, &bytes).unwrap();

    // Only that header looks old enough: segment 0 would go if it were trusted.
    let now = Timestamp::from_unix_nanos(
        i128::from(created - year) + i128::from(DAY.as_secs()) * 1_000_000_000 + 1,
    )
    .unwrap();
    let pruned = journal.prune_at(now).unwrap();
    assert_eq!(pruned.segments, 0);
    assert_eq!(segments(&dir), files);
}

#[test]
fn pruning_lowers_the_segment_count() {
    let (_tmp, dir, mut journal) = journal_dir();
    let files = segments(&dir);
    assert_eq!(journal.segments(), files.len());
    let (now, expired) = time_expiring_before(&files, 3);
    let pruned = journal.prune_at(now).unwrap();
    assert_eq!(pruned.segments, expired);
    assert_eq!(journal.segments(), segments(&dir).len());
}
