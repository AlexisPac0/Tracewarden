//! Property tests: invariants checked on many generated inputs rather than a few examples.

// Clippy exempts `#[test]` functions but not strategies and helpers; a panic fails the test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use proptest::collection::vec;
use proptest::option;
use proptest::prelude::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tw_schema::{
    Action, Arg, Argv, AuthenticationTarget, Body, ConnectionTarget, Container, ContainerId, Event,
    EventId, Feed, FilePath, FileTarget, Hostname, Keyword, LogRecord, MAX_ADDRESS, Outcome,
    PortTarget, Process, ProcessTarget, Protocol, RawText, Remote, Source, Start, Target,
    Timestamp, UserName, Work,
};

/// Any text of at most `max` bytes: either any Unicode characters (control characters
/// included), or printable ASCII up to exactly the limit.
fn text(max: usize) -> impl Strategy<Value = String> {
    prop_oneof![
        vec(any::<char>(), 0..=max / 4).prop_map(|chars| chars.into_iter().collect()),
        vec(0x20_u8..0x7f, 0..=max).prop_map(|bytes| bytes.into_iter().map(char::from).collect()),
    ]
}

fn non_empty_text(max: usize) -> impl Strategy<Value = String> {
    text(max).prop_filter("must not be empty", |s| !s.is_empty())
}

fn path() -> impl Strategy<Value = FilePath> {
    non_empty_text(FilePath::MAX_LEN).prop_map(|s| FilePath::new(s).unwrap())
}

/// A long argument, cheap to generate: a short random chunk of 1- to 4-byte characters,
/// repeated. Lengths and character boundaries still vary from case to case.
fn long_arg(max_repeat: usize) -> impl Strategy<Value = String> {
    let character = prop_oneof![any::<char>(), Just('é'), Just('€'), Just('🦀')];
    (vec(character, 1..40), 1..max_repeat).prop_map(|(chunk, n)| String::from_iter(chunk).repeat(n))
}

/// Arguments for whole events: mostly short, sometimes over the limits.
fn event_args() -> impl Strategy<Value = Vec<String>> {
    prop_oneof![
        8 => vec(text(64), 0..10),
        1 => vec(long_arg(300), 0..12),
    ]
}

/// Raw arguments as a sensor might see them, weighted towards every limit.
fn raw_args() -> impl Strategy<Value = Vec<String>> {
    prop_oneof![
        4 => vec(text(64), 0..10),
        1 => vec(text(Arg::MAX_LEN), 0..20),
        2 => vec(long_arg(300), 0..12),
        1 => vec("[a-z]{0,4}", 200..320),
        3 => budget_boundary(),
    ]
}

/// Long arguments that overflow the total budget, then short ones: the budget cut often lands
/// inside a multi-byte character and leaves a few bytes unused.
fn budget_boundary() -> impl Strategy<Value = Vec<String>> {
    (vec(long_arg(400), 6..12), vec("[a-z]{0,3}", 1..5)).prop_map(|(mut args, tail)| {
        args.extend(tail);
        args
    })
}

fn start() -> impl Strategy<Value = Start> {
    let remote = option::of((ip(), option::of(any::<u16>())));
    (
        option::of(any::<u32>()),
        option::of(1..=u32::MAX),
        option::of(path()),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        remote,
        option::of(proptest::sample::select(Work::ALL.to_vec())),
        option::of(proptest::collection::vec(any::<u8>(), 0..1100)),
        option::of((address(), option::of(address()))),
    )
        .prop_map(
            |(uid, pid, script, fileless, gained_root, own_network, remote, work, input, came)| {
                Start {
                    uid,
                    pid,
                    script,
                    fileless,
                    gained_root,
                    own_network,
                    remote: remote.map(|(ip, port)| Remote::new(ip, port)),
                    work,
                    input: input.map(Feed::truncating),
                    signed_by: came.clone().and_then(|(_, by)| by),
                    downloaded_from: came.map(|(from, _)| from),
                }
            },
        )
}

fn address() -> impl Strategy<Value = RawText> {
    vec(any::<u8>(), 1..=MAX_ADDRESS).prop_map(|bytes| RawText::new(bytes).unwrap())
}

fn target() -> impl Strategy<Value = Target> {
    prop_oneof![
        (path(), event_args(), start()).prop_map(|(exe, raw, start)| Target::Process(
            ProcessTarget {
                exe,
                argv: Argv::truncating(&raw),
                start
            }
        )),
        (path(), any::<bool>()).prop_map(|(path, scrambled)| Target::File(FileTarget {
            path,
            secret: None,
            scrambled,
            script: None,
            assistant: None,
        })),
        authentication(),
        port(),
        connection(),
    ]
}

fn ip() -> impl Strategy<Value = IpAddr> {
    prop_oneof![
        any::<u32>().prop_map(|v4| IpAddr::V4(Ipv4Addr::from(v4))),
        any::<u128>().prop_map(|v6| IpAddr::V6(Ipv6Addr::from(v6))),
    ]
}

fn port() -> impl Strategy<Value = Target> {
    (any::<bool>(), ip(), any::<u16>(), any::<bool>()).prop_map(|(tcp, address, number, is_new)| {
        Target::Port(PortTarget {
            protocol: if tcp { Protocol::Tcp } else { Protocol::Udp },
            // As whoever builds one must.
            address: address.to_canonical(),
            number,
            is_new,
        })
    })
}

fn connection() -> impl Strategy<Value = Target> {
    (path(), ip(), any::<u16>(), any::<bool>()).prop_map(|(program, ip, port, is_new)| {
        Target::Connection(ConnectionTarget {
            protocol: Protocol::Tcp,
            program,
            ip: ip.to_canonical(),
            port,
            is_new,
        })
    })
}

fn authentication() -> impl Strategy<Value = Target> {
    let keyword = "[a-z0-9._/-]{1,64}".prop_map(|word| Keyword::new(word).unwrap());
    // Names of any bytes, some past the limit so they are cut.
    let user = prop_oneof![
        text(64).prop_map(UserName::truncating),
        vec(any::<u8>(), 0..64).prop_map(UserName::truncating),
        vec(any::<u8>(), UserName::MAX_LEN..UserName::MAX_LEN + 8).prop_map(UserName::truncating),
    ];
    (
        keyword.clone(),
        any::<bool>(),
        user,
        option::of(keyword),
        option::of((ip(), option::of(any::<u16>()))),
    )
        .prop_map(|(service, success, user, method, source)| {
            Target::Authentication(AuthenticationTarget {
                service,
                outcome: if success {
                    Outcome::Success
                } else {
                    Outcome::Failure
                },
                user,
                method,
                source: source.map(|(ip, port)| Remote::new(ip, port)),
            })
        })
}

/// Raw text of any bytes, valid UTF-8 or not.
fn raw_text() -> impl Strategy<Value = RawText> {
    prop_oneof![
        text(64).prop_map(|text| RawText::new(text).unwrap()),
        vec(any::<u8>(), 0..64).prop_map(|bytes| RawText::new(bytes).unwrap()),
    ]
}

/// A process acting on a target, or a log record, possibly cut.
fn body() -> impl Strategy<Value = Body> {
    let actor = (any::<u32>(), option::of(any::<u32>()), any::<u32>(), path()).prop_map(
        |(pid, ppid, uid, exe)| Process {
            pid,
            ppid,
            uid,
            exe,
        },
    );
    prop_oneof![
        (actor, target()).prop_map(|(actor, target)| Body::Act { actor, target }),
        raw_text().prop_map(|record| Body::Log(LogRecord::new(record))),
        (vec(any::<u8>(), 0..64), 0..64_usize).prop_map(|(bytes, pad)| {
            let mut long = bytes;
            long.resize(RawText::MAX_LEN + 1 + pad, b'x');
            Body::Log(LogRecord::truncating(long))
        }),
    ]
}

fn event() -> impl Strategy<Value = Event> {
    // Years 1653 to 2286: wide enough to cover any real clock, inside the supported range.
    let time = (-10_i128.pow(19)..10_i128.pow(19))
        .prop_map(|nanos| Timestamp::from_unix_nanos(nanos).unwrap());
    let container = option::of(
        non_empty_text(ContainerId::MAX_LEN).prop_map(|id| Container {
            id: ContainerId::new(id).unwrap(),
        }),
    );
    (
        any::<u128>(),
        time,
        non_empty_text(Hostname::MAX_LEN),
        "[a-z0-9._-]{1,64}",
        "[a-z0-9_]{1,32}",
        body(),
        container,
        option::of(any::<u128>()),
    )
        .prop_map(
            |(id, time, host, source, action, body, container, caused_by)| Event {
                id: EventId::from_u128(id),
                time,
                host: Hostname::new(host).unwrap(),
                source: Source::new(source).unwrap(),
                action: Action::new(action).unwrap(),
                body,
                container,
                caused_by: caused_by.map(EventId::from_u128),
                seals: Vec::new(),
            },
        )
}

proptest! {
    #[test]
    fn every_valid_event_survives_a_json_round_trip(event in event()) {
        let json = event.to_json().unwrap();
        prop_assert!(!json.contains('\n'), "an encoded event must stay on one line");
        prop_assert!(json.len() <= tw_schema::MAX_EVENT_JSON_BYTES);
        prop_assert_eq!(Event::from_json(json.as_bytes()).unwrap(), event);
    }

    #[test]
    fn text_is_accepted_exactly_within_its_limits(
        s in prop_oneof![text(600), vec(any::<char>(), 0..1200).prop_map(String::from_iter)],
    ) {
        prop_assert_eq!(Hostname::new(s.clone()).is_ok(), !s.is_empty() && s.len() <= 253);
        prop_assert_eq!(ContainerId::new(s.clone()).is_ok(), !s.is_empty() && s.len() <= 128);
        prop_assert_eq!(FilePath::new(s.clone()).is_ok(), !s.is_empty());
    }

    #[test]
    fn arguments_and_paths_follow_their_limits(s in text(5000)) {
        prop_assert_eq!(Arg::new(s.clone()).is_ok(), s.len() <= 4096);
        prop_assert_eq!(FilePath::new(s.clone()).is_ok(), !s.is_empty() && s.len() <= 4096);
    }

    #[test]
    fn truncation_respects_every_limit_and_keeps_prefixes(raw in raw_args()) {
        let argv = Argv::truncating(&raw);
        let args = argv.args();

        // Within every limit, so the strict constructor accepts the same arguments.
        prop_assert!(Argv::new(args.to_vec()).is_ok());

        // Each argument kept is the start of the argument at the same position.
        prop_assert!(args.len() <= raw.len());
        for (kept, original) in args.iter().zip(&raw) {
            prop_assert!(original.starts_with(kept.as_str()));
        }

        // Only the last argument kept may be cut by the total budget: any earlier one is whole
        // or cut by the per-argument limit (at most 3 bytes short of it, for a split character).
        if let Some((_, earlier)) = args.split_last() {
            for (kept, original) in earlier.iter().zip(&raw) {
                let whole = kept.as_str().len() == original.len();
                let cut_per_argument = original.len() > Arg::MAX_LEN
                    && kept.as_str().len() > Arg::MAX_LEN - 4;
                prop_assert!(whole || cut_per_argument, "argument kept after a budget cut");
            }
        }

        let fits = raw.len() <= Argv::MAX_ARGS
            && raw.iter().all(|a| a.len() <= Arg::MAX_LEN)
            && raw.iter().map(String::len).sum::<usize>() <= Argv::MAX_TOTAL_BYTES;
        match argv.truncation() {
            None => {
                prop_assert!(fits);
                let kept: Vec<&str> = args.iter().map(Arg::as_str).collect();
                prop_assert_eq!(kept, raw.iter().map(String::as_str).collect::<Vec<_>>());
            }
            Some(truncation) => {
                prop_assert!(!fits);
                prop_assert_eq!(truncation.original_count(), raw.len() as u64);
                let bytes: usize = raw.iter().map(String::len).sum();
                prop_assert_eq!(truncation.original_bytes(), bytes as u64);
            }
        }
    }

    #[test]
    fn decoding_arbitrary_bytes_never_panics(bytes in vec(any::<u8>(), 0..512)) {
        let _ = Event::from_json(&bytes);
    }

    #[test]
    fn decoding_a_corrupted_event_never_panics(
        event in event(),
        position in any::<prop::sample::Index>(),
        byte in any::<u8>(),
    ) {
        let mut json = event.to_json().unwrap().into_bytes();
        let index = position.index(json.len());
        json[index] = byte;
        let _ = Event::from_json(&json);
    }
}
