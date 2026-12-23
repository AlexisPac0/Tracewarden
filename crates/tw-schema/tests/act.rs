//! The messages between `tw-core` and `tw-act`: what one writes, the other reads, and nothing else.

#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::io::Cursor;

use tw_schema::act::{Answer, Ask, MAX_BYTES, Outcome, Role, Seen, read, write};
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
    };
    let mut stream = Vec::new();
    write(&mut stream, &ask()).unwrap();
    write(&mut stream, &answer).unwrap();
    let mut stream = Cursor::new(stream);
    assert_eq!(read::<Ask>(&mut stream).unwrap(), Some(ask()));
    assert_eq!(read::<Answer>(&mut stream).unwrap(), Some(answer));
    assert_eq!(read::<Ask>(&mut stream).unwrap(), None);
}

#[test]
fn anything_else_is_refused() {
    let json = serde_json::to_string(&ask()).unwrap();
    assert_eq!(
        json,
        r#"{"id":7,"pid":4242,"seen":"2026-12-05T15:51:02Z","role":"parent","simulate":true}"#
    );
    for bad in [
        json.replace("\"simulate\":true", "\"simulate\":true,\"kill\":true"),
        json.replace("parent", "PARENT"),
        json.replace(",\"simulate\":true", ""),
        json.replace("4242", "-1"),
        "{}".to_owned(),
    ] {
        let frame = framing::encode_payload(bad.as_bytes(), MAX_BYTES).unwrap();
        let read = read::<Ask>(&mut Cursor::new(frame));
        assert!(matches!(read, Err(FrameError::Invalid(_))), "{bad}");
    }
    let huge = u32::try_from(MAX_BYTES + 1).unwrap().to_le_bytes();
    let read = read::<Ask>(&mut Cursor::new(huge));
    assert!(matches!(read, Err(FrameError::Oversized { .. })));
}
