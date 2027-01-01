//! Property test: whatever events are written, they read back identical and verify.

// Clippy exempts `#[test]` functions but not strategies and helpers; a panic fails the test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use proptest::collection::vec;
use proptest::prelude::*;
use tw_core::journal::{self, Entry, Journal, JournalConfig, Verification};
use tw_schema::{
    Action, Argv, Body, Event, EventId, FilePath, FileTarget, Hostname, Process, ProcessTarget,
    Source, Start, Target, Timestamp,
};

/// Any text, control characters included, of at most `max_chars` characters.
fn text(max_chars: usize) -> impl Strategy<Value = String> {
    vec(any::<char>(), 0..=max_chars).prop_map(String::from_iter)
}

fn path() -> impl Strategy<Value = FilePath> {
    text(80)
        .prop_map(|s| format!("/{s}"))
        .prop_map(|s| FilePath::new(s).unwrap())
}

fn event() -> impl Strategy<Value = Event> {
    let target = prop_oneof![
        (path(), vec(text(40), 0..8)).prop_map(|(exe, args)| Target::Process(ProcessTarget {
            exe,
            argv: Argv::truncating(&args),
            start: Start::default()
        })),
        // Occasionally an argv over the limits, to journal truncation metadata too.
        (path(), vec("[a-z]{0,8}", 250..300)).prop_map(|(exe, args)| Target::Process(
            ProcessTarget {
                exe,
                argv: Argv::truncating(&args),
                start: Start::default()
            }
        )),
        path().prop_map(|path| Target::File(FileTarget {
            path,
            secret: None,
            scrambled: false,
            script: None,
            assistant: None,
        })),
    ];
    (
        any::<u128>(),
        any::<i64>(),
        text(60).prop_filter("host must not be empty", |s| !s.is_empty()),
        "[a-z0-9._-]{1,20}",
        "[a-z0-9_]{1,12}",
        any::<(u32, u32, u32)>(),
        path(),
        target,
        proptest::option::of(any::<u128>()),
    )
        .prop_map(
            |(id, nanos, host, source, action, (pid, ppid, uid), exe, target, caused_by)| Event {
                id: EventId::from_u128(id),
                time: Timestamp::from_unix_nanos(i128::from(nanos)).unwrap(),
                host: Hostname::new(host).unwrap(),
                source: Source::new(source).unwrap(),
                action: Action::new(action).unwrap(),
                body: Body::Act {
                    actor: Process {
                        pid,
                        ppid: Some(ppid),
                        uid,
                        exe,
                    },
                    target,
                },
                container: None,
                caused_by: caused_by.map(EventId::from_u128),
                seals: Vec::new(),
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn any_events_written_read_back_identical_and_verify(
        events in vec(event(), 0..80),
        // Positions where the journal is closed and reopened, to exercise resuming.
        reopen_at in vec(any::<prop::sample::Index>(), 0..4),
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("journal");
        let config = JournalConfig { max_segment_bytes: 4096, ..JournalConfig::default() };
        let reopen_at: Vec<usize> = reopen_at.iter().map(|i| i.index(events.len() + 1)).collect();

        let (mut writer, _report) = Journal::open(&dir, config.clone()).unwrap();
        for (i, event) in events.iter().enumerate() {
            if reopen_at.contains(&i) {
                writer.close().unwrap();
                writer = Journal::open(&dir, config.clone()).unwrap().0;
            }
            prop_assert_eq!(writer.append(event).unwrap(), i as u64 + 1);
        }
        writer.close().unwrap();

        let read: Vec<Event> = journal::read(&dir)
            .unwrap()
            .map(|entry| match entry.unwrap() {
                Entry::Event { event, .. } => *event,
                other => panic!("unexpected entry {other:?}"),
            })
            .collect();
        prop_assert_eq!(&read, &events);

        let Verification::Intact(summary) = journal::verify(&dir).unwrap() else {
            panic!("a journal written normally must verify");
        };
        prop_assert_eq!(summary.records, events.len() as u64);
    }
}
