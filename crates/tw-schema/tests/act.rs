//! The messages between `tw-core` and `tw-act`: what one writes, the other reads, and nothing else.

#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::io::Cursor;

use tw_schema::act::{
    Answer, AnswerNamed, AnswerNetwork, Ask, AskNamed, AskNetwork, MAX_BYTES, Network, Outcome,
    Reply, Request, Role, Seen, read, write,
};
use tw_schema::framing::{self, FrameError};
use tw_schema::{FilePath, Timestamp};

fn ask() -> Ask {
    Ask {
        id: 7,
        pid: 4242,
        seen: Timestamp::from_unix_nanos(1_796_485_862_000_000_000).unwrap(),
        role: Role::Parent,
        simulate: true,
    }
}

#[test]
fn messages_go_there_and_back() {
    let longest = format!("/{}", "\u{1}".repeat(4095));
    let answer = Answer {
        id: 7,
        outcome: Outcome::WouldPause,
        process: Some(Seen {
            uid: 1000,
            exe: FilePath::new(longest).unwrap(),
        }),
        closed: 3,
        shut_out: true,
    };
    let requests = [
        Request::Stop(ask()),
        Request::Named(AskNamed {
            id: 9,
            pid: 4242,
            seen: ask().seen,
            asker: Some(1000),
        }),
        Request::Network(AskNetwork { id: 8, cut: true }),
    ];
    let replies = [
        Reply::Stop(answer),
        Reply::Named(AnswerNamed {
            id: 9,
            outcome: Outcome::NotYours,
            process: None,
            others: 2,
            left: 1,
            closed: 3,
            shut_out: false,
        }),
        Reply::Network(AnswerNetwork {
            id: 8,
            network: Network::NoFirewall,
        }),
    ];
    let mut stream = Vec::new();
    for (request, reply) in requests.iter().zip(&replies) {
        write(&mut stream, request).unwrap();
        write(&mut stream, reply).unwrap();
    }
    let mut stream = Cursor::new(stream);
    for (request, reply) in requests.into_iter().zip(replies) {
        assert_eq!(read(&mut stream).unwrap(), Some(request));
        assert_eq!(read(&mut stream).unwrap(), Some(reply));
    }
    assert_eq!(read::<Request>(&mut stream).unwrap(), None);
}

#[test]
fn what_was_closed_is_said_only_when_something_was() {
    let mut answer = Answer {
        id: 7,
        outcome: Outcome::Paused,
        process: None,
        closed: 0,
        shut_out: false,
    };
    let json = |answer: &Answer| serde_json::to_string(&Reply::Stop(answer.clone())).unwrap();
    assert_eq!(
        json(&answer),
        r#"{"stop":{"id":7,"outcome":"paused","process":null}}"#
    );
    answer.closed = 2;
    answer.shut_out = true;
    assert!(json(&answer).ends_with(r#""closed":2,"shut_out":true}}"#));
}

#[test]
fn anything_else_is_refused() {
    let json = serde_json::to_string(&Request::Stop(ask())).unwrap();
    assert_eq!(
        json,
        r#"{"stop":{"id":7,"pid":4242,"seen":"2026-12-05T15:51:02Z","role":"parent","simulate":true}}"#
    );
    for bad in [
        json.replace("\"simulate\":true", "\"simulate\":true,\"kill\":true"),
        json.replace("parent", "PARENT"),
        json.replace(",\"simulate\":true", ""),
        json.replace("4242", "-1"),
        json.replace("stop", "kill"),
        r#"{"network":{"id":7,"cut":true,"until":5}}"#.to_owned(),
        r#"{"network":{"id":7,"cut":"back"}}"#.to_owned(),
        r#"{"named":{"id":7,"pid":4242,"seen":"2026-12-05T15:51:02Z","asker":0,"name":"x"}}"#
            .to_owned(),
        r#"{"named":{"id":7,"pid":4242,"asker":0}}"#.to_owned(),
        "{}".to_owned(),
    ] {
        let frame = framing::encode_payload(bad.as_bytes(), MAX_BYTES).unwrap();
        let read = read::<Request>(&mut Cursor::new(frame));
        assert!(matches!(read, Err(FrameError::Invalid(_))), "{bad}");
    }
    let huge = u32::try_from(MAX_BYTES + 1).unwrap().to_le_bytes();
    let read = read::<Request>(&mut Cursor::new(huge));
    assert!(matches!(read, Err(FrameError::Oversized { .. })));
}

#[test]
fn each_outcome_has_the_name_it_is_written_with() {
    for outcome in [
        Outcome::Paused,
        Outcome::WouldPause,
        Outcome::Ended,
        Outcome::WouldEnd,
        Outcome::ShutOut,
        Outcome::WouldShutOut,
        Outcome::Gone,
        Outcome::Another,
        Outcome::System,
        Outcome::Vital,
        Outcome::Desktop,
        Outcome::NotYours,
        Outcome::TooMany,
        Outcome::Failed,
    ] {
        let json = serde_json::to_value(outcome).unwrap();
        assert_eq!(json, outcome.as_str());
    }
}
