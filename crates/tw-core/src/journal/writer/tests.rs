use super::*;

#[test]
fn a_payload_over_the_maximum_is_refused_and_nothing_is_written() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    let (mut journal, _) = Journal::open(&dir, JournalConfig::default()).unwrap();
    let before = journal.segment_len;

    let oversized = vec![b'x'; MAX_PAYLOAD_LEN + 1];
    assert!(matches!(
        journal.append_record(RecordKind::Event, &oversized),
        Err(JournalError::RecordTooLarge { len, max }) if len == MAX_PAYLOAD_LEN + 1
            && max == MAX_PAYLOAD_LEN
    ));
    assert_eq!(journal.segment_len, before);
    assert_eq!(
        std::fs::metadata(&journal.segment_path).unwrap().len(),
        before
    );
}

#[test]
fn a_poisoned_journal_refuses_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut journal, _) = Journal::open(tmp.path().join("j"), JournalConfig::default()).unwrap();
    journal.poisoned = true;
    assert!(matches!(
        journal.append_record(RecordKind::Event, b"{}"),
        Err(JournalError::Poisoned)
    ));
}

/// A journal of a few events over several segments, then one marker as given, verified.
fn verify_with_marker(payload: &[u8]) -> crate::journal::Verification {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("j");
    let config = JournalConfig {
        max_segment_bytes: 4096,
        retention: None,
        ..JournalConfig::default()
    };
    let (mut journal, _) = Journal::open(&dir, config).unwrap();
    for _ in 0..40 {
        journal
            .append_record(RecordKind::Event, &[b'x'; 300])
            .unwrap();
    }
    journal.append_record(RecordKind::Prune, payload).unwrap();
    journal.close().unwrap();
    crate::journal::verify(&dir).unwrap()
}

#[test]
fn a_prune_marker_must_point_to_a_segment_boundary() {
    use crate::journal::{BreakReason, Verification, format::encode_prune};

    // Record 3 is inside the first segment: no segment starts at 4.
    let inside = encode_prune(&Anchor {
        seq: 3,
        hash: Digest::from_bytes([9; 32]),
    });
    // At or after the marker itself.
    let ahead = encode_prune(&Anchor {
        seq: 41,
        hash: Digest::from_bytes([9; 32]),
    });
    for payload in [&inside[..], &ahead[..], &[0_u8; 12][..]] {
        assert!(matches!(
            verify_with_marker(payload),
            Verification::Broken(b) if b.reason == BreakReason::BadPayload && b.seq == Some(41)
        ));
    }
}

#[test]
fn a_poisoned_journal_never_reports_a_successful_sync() {
    // After a failed fsync, a retry may succeed although the data was dropped: once poisoned,
    // sync and close must keep failing rather than report records as durable.
    let tmp = tempfile::tempdir().unwrap();
    let (mut journal, _) = Journal::open(tmp.path().join("j"), JournalConfig::default()).unwrap();
    journal.append_record(RecordKind::Event, b"{}").unwrap();
    assert_eq!(journal.unsynced, 1);
    journal.poisoned = true;
    assert!(matches!(journal.sync(), Err(JournalError::Poisoned)));
    assert_eq!(journal.unsynced, 1);
    assert!(matches!(journal.close(), Err(JournalError::Poisoned)));
}

#[test]
fn a_record_whose_content_is_not_of_its_kind_is_refused_on_read() {
    use crate::journal::{Entry, Verification};

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("j");
    let (mut journal, _) = Journal::open(&dir, JournalConfig::default()).unwrap();
    let event = sample_event().to_json().unwrap();
    let alert = sample_alert().to_json().unwrap();
    journal
        .append_record(RecordKind::Alert, alert.as_bytes())
        .unwrap();
    journal
        .append_record(RecordKind::Alert, event.as_bytes())
        .unwrap();
    journal.close().unwrap();

    // Hash and link are intact: `verify` checks the chain, not what records hold.
    assert!(matches!(
        crate::journal::verify(&dir).unwrap(),
        Verification::Intact(_)
    ));
    let entries: Vec<_> = crate::journal::read(&dir).unwrap().collect();
    assert!(matches!(entries[0], Ok(Entry::Alert { seq: 1, .. })));
    assert!(matches!(
        entries[1],
        Err(JournalError::Decode { seq: 2, .. })
    ));
    assert_eq!(entries.len(), 2);

    // And an alert stored as an event.
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("j");
    let (mut journal, _) = Journal::open(&dir, JournalConfig::default()).unwrap();
    journal
        .append_record(RecordKind::Event, alert.as_bytes())
        .unwrap();
    journal.close().unwrap();
    let entries: Vec<_> = crate::journal::read(&dir).unwrap().collect();
    assert!(matches!(
        entries[0],
        Err(JournalError::Decode { seq: 1, .. })
    ));
}

fn sample_event() -> tw_schema::Event {
    use tw_schema::{
        Action, Argv, Body, Event, EventId, FilePath, Hostname, Process, ProcessTarget, Source,
        Start, Target, Timestamp,
    };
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

fn sample_alert() -> tw_schema::alert::Alert {
    use tw_schema::alert::{Alert, AlertsNotWritten, Body, FeatureId, Severity};
    use tw_schema::{EventId, Hostname, Timestamp};
    Alert {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("test-host").unwrap(),
        feature: FeatureId::new("TW-SELF-010").unwrap(),
        severity: Severity::High,
        title: "Alerts not written".to_owned(),
        rule: None,
        suppressed: None,
        body: Body::AlertsNotWritten(AlertsNotWritten {
            lost: 1,
            lost_total: 1,
        }),
    }
}
