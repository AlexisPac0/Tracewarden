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
