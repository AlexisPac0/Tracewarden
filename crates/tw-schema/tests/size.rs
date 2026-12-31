//! The encoded size of any valid event stays under `MAX_EVENT_JSON_BYTES`.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::net::{IpAddr, Ipv6Addr};

use tw_schema::alert::Sha256;
use tw_schema::{
    Action, Arg, Argv, ArgvTruncation, AuthenticationTarget, Body, Change, CommandLine, Container,
    ContainerId, CutText, Device, DeviceId, DeviceKind, Event, EventId, Feed, FileChange, FileKind,
    FileMode, FilePath, FileState, Hostname, Keyword, LogRecord, MAX_ADDRESS, MAX_EVENT_JSON_BYTES,
    Outcome, Privilege, Process, ProcessTarget, RawText, Remote, Sign, Source, Start, SystemChange,
    SystemName, Target, Timestamp, Trace, UserAgent, UserName, Verb, WebRequest, Work,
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
        body: Body::Act {
            actor: Process {
                pid: u32::MAX,
                ppid: Some(u32::MAX),
                uid: u32::MAX,
                exe: FilePath::new(worst(FilePath::MAX_LEN)).unwrap(),
            },
            target: Target::Process(ProcessTarget {
                exe: FilePath::new(worst(FilePath::MAX_LEN)).unwrap(),
                argv,
                start: Start {
                    uid: Some(u32::MAX),
                    pid: Some(u32::MAX),
                    script: Some(FilePath::new(worst(FilePath::MAX_LEN)).unwrap()),
                    fileless: true,
                    gained_root: true,
                    own_network: true,
                    remote: Some(Remote::new(
                        "2001:db8:1111:2222:3333:4444:5555:6666".parse().unwrap(),
                        Some(65535),
                    )),
                    work: Some(Work::MiningCommand),
                    input: Some(Feed::truncating(worst(Feed::MAX_LEN + 1))),
                    downloaded_from: Some(RawText::new(worst(MAX_ADDRESS)).unwrap()),
                    signed_by: Some(RawText::new(worst(MAX_ADDRESS)).unwrap()),
                },
            }),
        },
        container: Some(Container {
            id: ContainerId::new(worst(ContainerId::MAX_LEN)).unwrap(),
        }),
        caused_by: Some(EventId::from_u128(u128::MAX >> 2)),
        seals: Vec::new(),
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

/// The same header and actor, with another body.
fn worst_with(body: Body) -> Event {
    let mut event = worst_event();
    let Body::Act { actor, .. } = event.body else {
        unreachable!("worst_event builds a process event")
    };
    event.body = match body {
        Body::Act { target, .. } => Body::Act { actor, target },
        other => other,
    };
    event
}

fn worst_authentication() -> Event {
    let keyword = Keyword::new("a".repeat(Keyword::MAX_LEN)).unwrap();
    let mut user = worst(UserName::MAX_LEN).into_bytes();
    user.push(b'x');
    worst_with(Body::Act {
        actor: worst_event().actor().unwrap().clone(),
        target: Target::Authentication(AuthenticationTarget {
            service: keyword.clone(),
            outcome: Outcome::Failure,
            user: UserName::truncating(user),
            method: Some(keyword),
            source: Some(Remote::new(
                IpAddr::V6(Ipv6Addr::new(
                    0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
                )),
                Some(u16::MAX),
            )),
        }),
    })
}

fn worst_log() -> Event {
    // A cut record keeps its original length too.
    let mut record = worst(RawText::MAX_LEN).into_bytes();
    record.push(b'x');
    let log = FilePath::new(worst(FilePath::MAX_LEN)).unwrap();
    worst_with(Body::Log(LogRecord::truncating(record).read_from(log)))
}

fn worst_file_change() -> Event {
    let state = FileState {
        kind: FileKind::Folder,
        sha256: Some(Sha256::from_bytes([0xff; 32])),
        size: u64::MAX,
        mode: FileMode::new(u32::MAX),
        uid: u32::MAX,
        gid: u32::MAX,
    };
    worst_with(Body::FileChange(FileChange {
        path: FilePath::new(worst(FilePath::MAX_LEN)).unwrap(),
        change: Change::Modified {
            before: state,
            after: state,
        },
        privilege: Some(Privilege::Capabilities),
    }))
}

#[test]
fn the_largest_file_change_fits_in_the_bound() {
    assert_fits(&worst_file_change());
}

#[test]
fn the_largest_web_request_fits_far_below_the_bound() {
    fn cut<const MAX: usize>() -> CutText<MAX> {
        CutText::truncating(worst(MAX + 1))
    }
    let event = worst_with(Body::WebRequest(WebRequest {
        log: FilePath::new(worst(FilePath::MAX_LEN)).unwrap(),
        source: Remote::new(IpAddr::V6(Ipv6Addr::from([0xff; 16])), None),
        verb: Some(Verb::new("A".repeat(Verb::MAX_LEN)).unwrap()),
        uri: cut(),
        status: WebRequest::MAX_STATUS,
        user_agent: Some(cut() as UserAgent),
        sign: Some(Sign::CrossSiteScripting),
        size: Some(u64::MAX),
        is_fallback: true,
    }));
    assert_fits(&event);
    assert!(event.to_json().unwrap().len() < 64 * 1024);
}

#[test]
fn the_largest_device_fits_far_below_the_bound() {
    let said = || Some(RawText::new(worst(Device::MAX_TEXT)).unwrap());
    let event = worst_with(Body::Device(Device {
        port: Keyword::new("a".repeat(Keyword::MAX_LEN)).unwrap(),
        vendor_id: DeviceId::new(u16::MAX),
        product_id: DeviceId::new(u16::MAX),
        vendor: said(),
        product: said(),
        serial: said(),
        kinds: DeviceKind::ALL.into_iter().collect(),
        is_new: true,
    }));
    assert_fits(&event);
    assert!(event.to_json().unwrap().len() < 64 * 1024);
}

#[test]
fn the_largest_change_of_the_system_fits_in_the_bound() {
    let event = worst_with(Body::System(SystemChange {
        what: Trace::AntivirusWeakened,
        name: Some(SystemName::truncating(worst(SystemName::MAX_LEN + 1))),
        exe: Some(FilePath::new(worst(FilePath::MAX_LEN)).unwrap()),
        pid: Some(u32::MAX),
        command: Some(CommandLine::truncating(worst(CommandLine::MAX_LEN + 1))),
        user: Some(UserName::truncating(worst(UserName::MAX_LEN + 1))),
        is_suspicious: true,
    }));
    assert_fits(&event);
    assert!(event.to_json().unwrap().len() < 128 * 1024);
}

/// The event encodes within the bound and decodes back unchanged.
fn assert_fits(event: &Event) {
    let json = event.to_json().unwrap();
    println!(
        "worst-case {} event: {} bytes",
        event.category(),
        json.len()
    );
    assert!(
        json.len() <= MAX_EVENT_JSON_BYTES,
        "{}: {} bytes, bound is {MAX_EVENT_JSON_BYTES}",
        event.category(),
        json.len()
    );
    assert_eq!(&Event::from_json(json.as_bytes()).unwrap(), event);
}

#[test]
fn the_largest_log_event_fits_in_the_bound() {
    assert_fits(&worst_log());
}

#[test]
fn the_largest_authentication_event_fits_far_below_the_bound() {
    let event = worst_authentication();
    assert_fits(&event);
    // The username is cut at 1 KiB: the actor's path, not the name, is what weighs most.
    assert!(event.to_json().unwrap().len() < 64 * 1024);
}

#[test]
fn bytes_that_are_not_utf8_cost_less_than_escaped_text() {
    // An array of byte values costs at most 4 bytes per byte ("255,"), less than the 6 of
    // "\u0001", so the worst case above is the escaped string.
    let raw = RawText::new(vec![0xff; RawText::MAX_LEN]).unwrap();
    let text = RawText::new(worst(RawText::MAX_LEN)).unwrap();
    let len = |raw: &RawText| serde_json::to_string(raw).unwrap().len();
    assert!(len(&raw) < len(&text));
}
