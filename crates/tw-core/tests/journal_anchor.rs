//! The anchor hook: `head` gives the last record, and `verify_against` checks the journal
//! against an anchor kept elsewhere. It detects what `verify` alone cannot: a cut tail and a
//! chain rewritten from the start.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};

use tw_core::journal::{
    self, Anchor, BreakReason, Digest, Journal, JournalConfig, RECORD_OVERHEAD, SEGMENT_HEADER_LEN,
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

fn config() -> JournalConfig {
    JournalConfig {
        max_segment_bytes: 4096,
        ..JournalConfig::default()
    }
}

/// A closed journal of `count` events over small segments, and its head.
fn journal_with(count: usize) -> (tempfile::TempDir, PathBuf, Option<Anchor>) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    let head = write_events(&dir, count);
    (tmp, dir, head)
}

fn write_events(dir: &Path, count: usize) -> Option<Anchor> {
    let (mut journal, _report) = Journal::open(dir, config()).unwrap();
    for n in 0..count {
        journal.append(&event(n)).unwrap();
    }
    let head = journal.head();
    journal.close().unwrap();
    head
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

fn intact(verification: Verification) -> journal::Summary {
    match verification {
        Verification::Intact(summary) => summary,
        Verification::Broken(broken) => panic!("expected intact: {broken}"),
    }
}

fn reason(verification: Verification) -> BreakReason {
    match verification {
        Verification::Broken(broken) => broken.reason,
        Verification::Intact(summary) => panic!("expected a break: {summary:?}"),
    }
}

#[test]
fn head_is_the_last_record_and_survives_reopening() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    let (mut journal, _report) = Journal::open(&dir, config()).unwrap();
    assert_eq!(journal.head(), None);
    for n in 0..200 {
        journal.append(&event(n)).unwrap();
    }
    let head = journal.head().unwrap();
    assert_eq!(head.seq, 200);
    journal.close().unwrap();

    assert_eq!(intact(journal::verify(&dir).unwrap()).last, Some(head));
    let (journal, _report) = Journal::open(&dir, config()).unwrap();
    assert_eq!(journal.head(), Some(head));
}

#[test]
fn head_of_an_empty_newest_segment_is_the_record_before_it() {
    // A crash right after a rotation can leave the newest segment with only its header.
    let (_tmp, dir, _head) = journal_with(200);
    let newest = segments(&dir).last().unwrap().clone();
    let bytes = fs::read(&newest).unwrap();
    let before = Anchor {
        seq: first_seq(&newest) - 1,
        hash: Digest::from_bytes(bytes[24..56].try_into().unwrap()),
    };
    OpenOptions::new()
        .write(true)
        .open(&newest)
        .unwrap()
        .set_len(SEGMENT_HEADER_LEN as u64)
        .unwrap();

    let (mut journal, report) = Journal::open(&dir, config()).unwrap();
    assert!(report.is_clean());
    assert_eq!(journal.head(), Some(before));
    assert_eq!(journal.append(&event(0)).unwrap(), before.seq + 1);
}

#[test]
fn the_head_and_older_anchors_verify() {
    let (_tmp, dir, head) = journal_with(200);
    let head = head.unwrap();
    let summary = intact(journal::verify_against(&dir, &head).unwrap());
    assert_eq!(summary.last, Some(head));

    // An anchor exported earlier: the journal has grown since.
    let (_tmp, dir, older) = journal_with(50);
    let older = older.unwrap();
    write_events(&dir, 100);
    intact(journal::verify_against(&dir, &older).unwrap());
}

#[test]
fn a_cut_tail_passes_verify_but_not_the_anchor() {
    let (_tmp, dir, head) = journal_with(200);
    let head = head.unwrap();
    // Remove the last complete record: the chain that remains is valid.
    let newest = segments(&dir).last().unwrap().clone();
    let bytes = fs::read(&newest).unwrap();
    let mut offset = SEGMENT_HEADER_LEN;
    let mut last_start = offset;
    while offset < bytes.len() {
        last_start = offset;
        let len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += RECORD_OVERHEAD + len;
    }
    fs::write(&newest, &bytes[..last_start]).unwrap();

    intact(journal::verify(&dir).unwrap());
    assert_eq!(
        reason(journal::verify_against(&dir, &head).unwrap()),
        BreakReason::TailMissing {
            anchor_seq: 200,
            last_seq: 199,
        }
    );
}

#[test]
fn a_chain_rewritten_from_the_start_passes_verify_but_not_the_anchor() {
    let (_tmp, dir, head) = journal_with(200);
    let head = head.unwrap();
    // Root replaces the whole journal with a consistent forgery of the same length.
    fs::remove_dir_all(&dir).unwrap();
    write_events(&dir, 200);

    intact(journal::verify(&dir).unwrap());
    assert_eq!(
        reason(journal::verify_against(&dir, &head).unwrap()),
        BreakReason::AnchorMismatch { seq: 200 }
    );
}

#[test]
fn an_anchor_older_than_retention_is_reported_not_passed() {
    let (_tmp, dir, _head) = journal_with(200);
    let (mut journal, _report) = Journal::open(&dir, config()).unwrap();
    let far_future = Timestamp::from_unix_nanos(i128::from(i64::MAX)).unwrap();
    let through = journal.prune_at(far_future).unwrap().through.unwrap();
    journal.close().unwrap();

    // The last record removed is still known, from the next segment's header.
    intact(journal::verify_against(&dir, &through).unwrap());
    let forged = Anchor {
        seq: through.seq,
        hash: Digest::from_bytes([7; 32]),
    };
    assert_eq!(
        reason(journal::verify_against(&dir, &forged).unwrap()),
        BreakReason::AnchorMismatch { seq: through.seq }
    );
    // Anything older cannot be checked any more.
    let old = Anchor {
        seq: 10,
        hash: Digest::from_bytes([7; 32]),
    };
    assert_eq!(
        reason(journal::verify_against(&dir, &old).unwrap()),
        BreakReason::AnchorPruned {
            anchor_seq: 10,
            first_seq: through.seq + 1,
        }
    );
}

#[test]
fn a_broken_chain_is_reported_before_the_anchor_is_checked() {
    let (_tmp, dir, head) = journal_with(200);
    let first = segments(&dir)[0].clone();
    let mut bytes = fs::read(&first).unwrap();
    bytes[SEGMENT_HEADER_LEN + 60] ^= 0x01;
    fs::write(&first, &bytes).unwrap();
    assert_eq!(
        reason(journal::verify_against(&dir, &head.unwrap()).unwrap()),
        BreakReason::Modified
    );
}
