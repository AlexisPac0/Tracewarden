//! The encoded size of any valid event stays under `MAX_EVENT_JSON_BYTES`.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use tw_schema::{
    Action, Arg, Argv, ArgvTruncation, Container, ContainerId, Event, EventId, FilePath, Hostname,
    MAX_EVENT_JSON_BYTES, Process, ProcessTarget, Source, Target, Timestamp,
};

/// `\u{1}` is written `\u0001` in JSON: 6 bytes for 1, the worst expansion there is.
fn worst(len: usize) -> String {
    "\u{1}".repeat(len)
}

/// Every limit filled with the character that expands most, plus the widest numbers.
fn worst_event() -> Event {
    // 256 arguments of 128 bytes fill the 32 KiB budget and add the most separators.
    let args: Vec<Arg> = (0..Argv::MAX_ARGS)
        .map(|_| Arg::new(worst(Argv::MAX_TOTAL_BYTES / Argv::MAX_ARGS)).unwrap())
        .collect();
    let argv = Argv::with_truncation(args, ArgvTruncation::new(u64::MAX, u64::MAX)).unwrap();
    Event {
        id: EventId::from_u128(u128::MAX >> 2),
        time: Timestamp::from_unix_nanos(-377_700_000_000_000_000_001).unwrap(),
        host: Hostname::new(worst(Hostname::MAX_LEN)).unwrap(),
        source: Source::new("s".repeat(Source::MAX_LEN)).unwrap(),
        action: Action::new("a".repeat(Action::MAX_LEN)).unwrap(),
        actor: Process {
            pid: u32::MAX,
            ppid: u32::MAX,
            uid: u32::MAX,
            exe: FilePath::new(worst(FilePath::MAX_LEN)).unwrap(),
        },
        target: Target::Process(ProcessTarget {
            exe: FilePath::new(worst(FilePath::MAX_LEN)).unwrap(),
            argv,
        }),
        container: Some(Container {
            id: ContainerId::new(worst(ContainerId::MAX_LEN)).unwrap(),
        }),
        caused_by: Some(EventId::from_u128(u128::MAX >> 2)),
    }
}

#[test]
fn the_largest_possible_event_fits_in_the_bound() {
    let json = worst_event().to_json().unwrap();
    println!("worst-case event: {} bytes", json.len());
    assert!(
        json.len() <= MAX_EVENT_JSON_BYTES,
        "{} bytes, bound is {MAX_EVENT_JSON_BYTES}",
        json.len()
    );
    // The worst case must be a real stress of the bound, not a tiny event.
    assert!(
        json.len() > MAX_EVENT_JSON_BYTES / 4,
        "{} bytes",
        json.len()
    );
}

#[test]
fn the_worst_case_round_trips() {
    let event = worst_event();
    let json = event.to_json().unwrap();
    assert_eq!(Event::from_json(json.as_bytes()).unwrap(), event);
}
