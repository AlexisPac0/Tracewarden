//! Framing of events on the sensor socket: a preamble, then length-prefixed JSON frames.
//!
//! The reader treats every byte as hostile: the length is checked before anything is allocated
//! or read, and every malformed input has its own error.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::io::{self, Cursor, Read};

use tw_schema::framing::{self, FrameError, PREAMBLE};
use tw_schema::{
    Action, Argv, Body, Event, EventId, FilePath, Hostname, MAX_EVENT_JSON_BYTES, Process,
    ProcessTarget, Source, Start, Target, Timestamp,
};

fn event(n: usize) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("test-host").unwrap(),
        source: Source::new("tw-sensor.heartbeat").unwrap(),
        action: Action::new("heartbeat").unwrap(),
        body: Body::Act {
            actor: Process {
                pid: 100,
                ppid: Some(1),
                uid: 0,
                exe: FilePath::new("/usr/bin/tw-sensor").unwrap(),
            },
            target: Target::Process(ProcessTarget {
                exe: FilePath::new("/usr/bin/tw-sensor").unwrap(),
                argv: Argv::truncating(["tw-sensor".to_owned(), n.to_string()]),
                start: Start::default(),
            }),
        },
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut bytes = u32::try_from(payload.len()).unwrap().to_le_bytes().to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

/// A reader that hands out `bytes`, then panics if asked for more: proves that the frame
/// reader stops after the length.
struct PanicsAfter {
    bytes: Cursor<Vec<u8>>,
}

impl Read for PanicsAfter {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.bytes.read(buf)?;
        assert!(
            read > 0 || buf.is_empty(),
            "the reader went past the length prefix"
        );
        Ok(read)
    }
}

#[test]
fn frames_written_read_back_in_order_then_a_clean_end() {
    let events: Vec<Event> = (0..5).map(event).collect();
    let mut stream = Vec::new();
    framing::write_preamble(&mut stream).unwrap();
    for e in &events {
        stream.extend_from_slice(&framing::encode_frame(e).unwrap());
    }

    let mut reader = Cursor::new(stream);
    framing::read_preamble(&mut reader).unwrap();
    for e in &events {
        assert_eq!(&framing::read_frame(&mut reader).unwrap().unwrap(), e);
    }
    assert!(framing::read_frame(&mut reader).unwrap().is_none());
}

#[test]
fn the_preamble_is_twsensr_and_version_1() {
    assert_eq!(&PREAMBLE, b"TWSENSR\x01");
}

#[test]
fn a_wrong_or_short_preamble_is_refused() {
    for bytes in [&b"TWSENSR\x02"[..], b"GET / HT", b"TWSE", b""] {
        assert!(
            matches!(
                framing::read_preamble(&mut Cursor::new(bytes)),
                Err(FrameError::BadPreamble)
            ),
            "{bytes:?}"
        );
    }
}

#[test]
fn an_oversized_length_is_refused_before_reading_the_payload() {
    for len in [MAX_EVENT_JSON_BYTES as u32 + 1, u32::MAX] {
        let mut reader = PanicsAfter {
            bytes: Cursor::new(len.to_le_bytes().to_vec()),
        };
        assert!(matches!(
            framing::read_frame(&mut reader),
            Err(FrameError::Oversized { len: found, .. }) if found == u64::from(len)
        ));
    }
}

#[test]
fn a_length_of_exactly_the_maximum_is_read() {
    // Not oversized: it fails later, as invalid JSON.
    let payload = vec![b'x'; MAX_EVENT_JSON_BYTES];
    assert!(matches!(
        framing::read_frame(&mut Cursor::new(frame(&payload))),
        Err(FrameError::Invalid(_))
    ));
}

#[test]
fn a_zero_length_frame_is_refused() {
    assert!(matches!(
        framing::read_frame(&mut Cursor::new(frame(b""))),
        Err(FrameError::Empty)
    ));
}

#[test]
fn a_frame_cut_short_is_truncated() {
    let full = framing::encode_frame(&event(1)).unwrap();
    for cut in [1, 3, 4, 10, full.len() - 1] {
        assert!(
            matches!(
                framing::read_frame(&mut Cursor::new(&full[..cut])),
                Err(FrameError::Truncated)
            ),
            "cut at {cut}"
        );
    }
}

#[test]
fn invalid_json_and_a_wrong_schema_version_are_invalid() {
    let good = event(1).to_json().unwrap();
    let other_version = good.replacen(tw_schema::SCHEMA_VERSION, "tw.event/9", 1);
    for payload in ["not json", "{}", other_version.as_str()] {
        assert!(
            matches!(
                framing::read_frame(&mut Cursor::new(frame(payload.as_bytes()))),
                Err(FrameError::Invalid(_))
            ),
            "{payload}"
        );
    }
}

#[test]
fn errors_name_what_went_wrong_without_echoing_raw_input() {
    let error = FrameError::Oversized {
        len: 1 << 30,
        max: MAX_EVENT_JSON_BYTES as u64,
    };
    assert!(error.to_string().contains("1073741824"));
    let payload = "\u{1b}[31mnot json\n";
    let Err(error) = framing::read_frame(&mut Cursor::new(frame(payload.as_bytes()))) else {
        panic!("expected an error");
    };
    let text = error.to_string();
    assert!(!text.contains('\u{1b}') && !text.contains('\n'), "{text:?}");
}

#[test]
fn json_errors_never_carry_control_characters_from_the_input() {
    // serde_json echoes unknown keys and unexpected strings in its messages: a peer could put
    // a terminal escape or a newline there to forge a log line.
    let good = event(1).to_json().unwrap();
    let evil_key = good.replacen("{", r#"{"\u001b[31mevil\nINFO fake line\r ":1,"#, 1);
    let evil_value = good.replacen(
        r#""host":"test-host""#,
        &format!(
            r#""host":{{"x":"\u001b]0;pwned\u0007{}"}}"#,
            "A".repeat(5000)
        ),
        1,
    );
    for payload in [evil_key, evil_value] {
        let Err(FrameError::Invalid(error)) =
            framing::read_frame(&mut Cursor::new(frame(payload.as_bytes())))
        else {
            panic!("expected an invalid event");
        };
        let text = FrameError::Invalid(error).to_string();
        assert!(
            !text.chars().any(|c| c.is_control() || c == '\u{2028}'),
            "{text:?}"
        );
        assert!(
            text.chars().count() < 600,
            "messages are capped: {}",
            text.len()
        );
    }
}

#[test]
fn escaped_characters_stay_visible() {
    // Hidden characters are shown, not dropped: a reader sees that someone tried.
    let good = event(1).to_json().unwrap();
    let payload = good.replacen("{", r#"{"a\u001bb\nc":1,"#, 1);
    let Err(error) = framing::read_frame(&mut Cursor::new(frame(payload.as_bytes()))) else {
        panic!("expected an invalid event");
    };
    let text = error.to_string();
    assert!(text.contains(r"a\u{1b}b\u{a}c"), "{text}");
}

#[test]
fn a_backslash_in_the_input_cannot_imitate_an_escape() {
    // The JSON key below decodes to `a\u{a}b` written out: a backslash, not a newline.
    let good = event(1).to_json().unwrap();
    let payload = good.replacen("{", r#"{"a\\u{a}b":1,"#, 1);
    let Err(error) = framing::read_frame(&mut Cursor::new(frame(payload.as_bytes()))) else {
        panic!("expected an invalid event");
    };
    let text = error.to_string();
    assert!(text.contains(r"a\\u{a}b"), "{text}");
}

// The length check, shared with other protocols (the local API, ADR 0010).

#[test]
fn a_payload_over_its_own_maximum_is_refused_before_reading() {
    for len in [101_u32, u32::MAX] {
        let mut reader = PanicsAfter {
            bytes: Cursor::new(len.to_le_bytes().to_vec()),
        };
        assert!(matches!(
            framing::read_payload(&mut reader, 100),
            Err(FrameError::Oversized { len: found, max: 100 }) if found == u64::from(len)
        ));
    }
}

#[test]
fn payloads_round_trip_within_their_maximum() {
    let mut stream = framing::encode_payload(b"hello", 100).unwrap();
    stream.extend(framing::encode_payload(&[b'x'; 100], 100).unwrap());
    let mut reader = Cursor::new(stream);
    assert_eq!(
        framing::read_payload(&mut reader, 100).unwrap().unwrap(),
        b"hello"
    );
    assert_eq!(
        framing::read_payload(&mut reader, 100).unwrap().unwrap(),
        [b'x'; 100]
    );
    assert!(framing::read_payload(&mut reader, 100).unwrap().is_none());
    assert!(matches!(
        framing::encode_payload(&[0; 101], 100),
        Err(FrameError::Oversized { len: 101, max: 100 })
    ));
    assert!(matches!(
        framing::encode_payload(b"", 100),
        Err(FrameError::Empty)
    ));
}

#[test]
fn any_preamble_can_be_expected() {
    assert!(framing::expect_preamble(&mut Cursor::new(b"TWLOCAL\x01"), b"TWLOCAL\x01").is_ok());
    assert!(matches!(
        framing::expect_preamble(&mut Cursor::new(&PREAMBLE), b"TWLOCAL\x01"),
        Err(FrameError::BadPreamble)
    ));
}

#[test]
fn other_protocols_get_the_same_escaped_json_errors() {
    // An unknown variant is echoed by serde_json; through JsonError it is escaped and capped.
    #[derive(Debug, serde::Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Request {
        Status,
    }
    let raw = serde_json::from_str::<Request>("\"\\u001b]0;x\\u0007\\nstop\"").unwrap_err();
    let text = tw_schema::JsonError::from(raw).to_string();
    assert!(!text.chars().any(char::is_control), "{text:?}");
    assert!(text.contains(r"\u{1b}"), "{text}");
}
