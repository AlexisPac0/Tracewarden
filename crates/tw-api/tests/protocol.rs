//! The local API's format (ADR 0010): one framed request, one framed response, sizes checked
//! before allocation, requests decoded strictly.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::io::{self, Cursor, Read};
use std::path::Path;

use tw_api::{
    AlertsStatus, ApiError, BusStatus, JournalHead, JournalStatus, LastOpen, ListenerStatus,
    LoginsStatus, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, PREAMBLE, Request, Response, RulesStatus,
    SensorConnection, SensorStatus, Status, StoppedStatus, SubscriberStatus,
};
use tw_schema::Timestamp;

fn status() -> Status {
    Status {
        version: "0.1.0".to_owned(),
        started_at: Timestamp::from_unix_nanos(1_765_000_000_000_000_000).unwrap(),
        uptime_secs: 42,
        sensor: SensorStatus {
            connections: vec![SensorConnection {
                pid: 1234,
                since: Timestamp::from_unix_nanos(1_765_000_001_000_000_000).unwrap(),
            }],
        },
        bus: BusStatus {
            published: 10,
            delivered: 9,
            dropped: 1,
            subscribers: vec![SubscriberStatus {
                name: "storage".to_owned(),
                delivered: 9,
                dropped: 1,
            }],
        },
        listener: ListenerStatus {
            accepted: 1,
            events: 10,
            ..ListenerStatus::default()
        },
        logins: LoginsStatus::default(),
        web: tw_api::WebStatus::default(),
        bans: tw_api::BansStatus::default(),
        pauses: tw_api::PausesStatus::default(),
        network: tw_api::NetworkStatus::default(),
        devices: tw_api::DevicesStatus::default(),
        approvals: tw_api::ApprovalsStatus::default(),
        journal: JournalStatus {
            head: Some(JournalHead {
                seq: 11,
                hash: "ab".repeat(32),
            }),
            segments: 1,
            last_open: LastOpen::Clean,
        },
        profile: tw_api::ProfileStatus::default(),
        rules: RulesStatus::default(),
        alerts: AlertsStatus::default(),
    }
}

/// Bytes a client sends: the preamble, then the request frame.
fn request_bytes(json: &[u8]) -> Vec<u8> {
    let mut bytes = PREAMBLE.to_vec();
    bytes.extend(u32::try_from(json.len()).unwrap().to_le_bytes());
    bytes.extend_from_slice(json);
    bytes
}

/// Tells whether an error is the expected kind.
type ErrorKind = fn(&ApiError) -> bool;

fn frame(json: &[u8]) -> Vec<u8> {
    let mut bytes = u32::try_from(json.len()).unwrap().to_le_bytes().to_vec();
    bytes.extend_from_slice(json);
    bytes
}

/// A reader that hands out `bytes`, then panics if asked for more: proves a frame's length is
/// refused before its payload is read.
struct PanicsAfter(Cursor<Vec<u8>>);

impl Read for PanicsAfter {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.0.read(buf)?;
        assert!(read > 0 || buf.is_empty(), "read past the length prefix");
        Ok(read)
    }
}

#[test]
fn the_preamble_is_twlocal_version_1() {
    assert_eq!(&PREAMBLE, b"TWLOCAL\x01");
}

#[test]
fn a_status_request_round_trips_and_has_the_documented_form() {
    let mut bytes = Vec::new();
    tw_api::write_request(&mut bytes, &Request::Status).unwrap();
    assert_eq!(bytes, request_bytes(br#"{"request":"status"}"#));
    assert_eq!(
        tw_api::read_request(&mut Cursor::new(bytes)).unwrap(),
        Request::Status
    );
}

#[test]
fn a_history_request_has_the_documented_form_too() {
    let mut bytes = Vec::new();
    tw_api::write_request(&mut bytes, &Request::History).unwrap();
    assert_eq!(bytes, request_bytes(br#"{"request":"history"}"#));
    assert_eq!(
        tw_api::read_request(&mut Cursor::new(bytes)).unwrap(),
        Request::History
    );
}

#[test]
fn cutting_the_network_is_asked_and_never_giving_it_back() {
    let mut bytes = Vec::new();
    tw_api::write_request(&mut bytes, &Request::CutNetwork).unwrap();
    assert_eq!(bytes, request_bytes(br#"{"request":"cut_network"}"#));
    assert_eq!(
        tw_api::read_request(&mut Cursor::new(bytes)).unwrap(),
        Request::CutNetwork
    );
    let mut bytes = Vec::new();
    tw_api::write_response(&mut bytes, &Response::Network("cut".to_owned())).unwrap();
    assert_eq!(bytes[4..], *br#"{"network":"cut"}"#);
}

#[test]
fn an_alert_is_all_that_can_be_named_to_be_stopped() {
    let mut bytes = Vec::new();
    tw_api::write_request(&mut bytes, &Request::Stop(812)).unwrap();
    assert_eq!(bytes, request_bytes(br#"{"request":{"stop":812}}"#));
    assert_eq!(
        tw_api::read_request(&mut Cursor::new(bytes)).unwrap(),
        Request::Stop(812)
    );
    let done = StoppedStatus {
        state: "paused".to_owned(),
        pid: 4242,
        ..StoppedStatus::default()
    };
    assert!(done.is_done() && !done.needs_admin());
    let mut bytes = Vec::new();
    tw_api::write_response(&mut bytes, &Response::Stopped(done.clone())).unwrap();
    let read = tw_api::read_response(&mut Cursor::new(bytes)).unwrap();
    assert_eq!(read, Response::Stopped(done));
    // What is not known is no trouble for an older one.
    let little = br#"{"stopped":{"state":"not_yours","pid":7}}"#;
    let read: Response = serde_json::from_slice(little).unwrap();
    assert!(matches!(read, Response::Stopped(done) if done.needs_admin() && !done.is_done()));
}

#[test]
fn the_story_of_an_alert_is_asked_by_its_number() {
    let mut bytes = Vec::new();
    tw_api::write_request(&mut bytes, &Request::Story(812)).unwrap();
    assert_eq!(bytes, request_bytes(br#"{"request":{"story":812}}"#));
    assert_eq!(
        tw_api::read_request(&mut Cursor::new(bytes)).unwrap(),
        Request::Story(812)
    );
    // The least that is said of a program and of what it did.
    let little = br#"{"story":{"alert":812,"programs":[{"id":0,"pid":7,"program":"/tmp/x"}],
        "steps":[{"at":"2026-12-31T14:00:00Z","what":"went"}]}}"#;
    let Response::Story(Some(story)) = serde_json::from_slice(little).unwrap() else {
        panic!();
    };
    assert_eq!((story.programs[0].by, story.steps[0].times), (None, 1));
    let mut bytes = Vec::new();
    let response = Response::Story(Some(story));
    tw_api::write_response(&mut bytes, &response).unwrap();
    assert_eq!(
        tw_api::read_response(&mut Cursor::new(bytes)).unwrap(),
        response
    );
    let mut bytes = Vec::new();
    tw_api::write_response(&mut bytes, &Response::Story(None)).unwrap();
    assert_eq!(bytes[4..], *br#"{"story":null}"#);
}

#[test]
fn requests_are_decoded_strictly() {
    for json in [
        &br#"{"request":{"story":"812"}}"#[..],
        &br#"{"request":"status","extra":1}"#[..],
        br#"{"request":"stop"}"#,
        br#"{"request":{"stop":"xmrig"}}"#,
        br#"{"request":{"stop":812,"pid":1}}"#,
        br#"{"request":"give_network_back"}"#,
        br#"{"request":"Status"}"#,
        br#"{}"#,
        br#"[]"#,
        b"not json",
    ] {
        let result = tw_api::read_request(&mut Cursor::new(request_bytes(json)));
        assert!(
            matches!(result, Err(ApiError::Invalid(_))),
            "{}: {result:?}",
            String::from_utf8_lossy(json)
        );
    }
}

#[test]
fn an_oversized_request_is_refused_before_reading_it() {
    for len in [MAX_REQUEST_BYTES as u32 + 1, u32::MAX] {
        let mut bytes = PREAMBLE.to_vec();
        bytes.extend(len.to_le_bytes());
        let result = tw_api::read_request(&mut PanicsAfter(Cursor::new(bytes)));
        assert!(matches!(result, Err(ApiError::Oversized)), "{result:?}");
    }
}

#[test]
fn a_bad_preamble_an_empty_or_cut_request_are_refused() {
    let sensor = [&b"TWSENSR\x01"[..], &frame(br#"{"request":"status"}"#)].concat();
    let cases: [(&[u8], ErrorKind); 5] = [
        (&sensor, |e| matches!(e, ApiError::BadPreamble)),
        (b"", |e| matches!(e, ApiError::BadPreamble)),
        (&PREAMBLE, |e| matches!(e, ApiError::Truncated)),
        (&request_bytes(b""), |e| matches!(e, ApiError::Empty)),
        (&request_bytes(br#"{"request":"status"}"#)[..12], |e| {
            matches!(e, ApiError::Truncated)
        }),
    ];
    for (bytes, expected) in cases {
        let error = tw_api::read_request(&mut Cursor::new(bytes.to_vec())).unwrap_err();
        assert!(expected(&error), "{bytes:?}: {error:?}");
    }
}

#[test]
fn a_status_response_round_trips() {
    for response in [
        Response::Status(Box::new(status())),
        Response::Error("busy".to_owned()),
    ] {
        let mut bytes = Vec::new();
        tw_api::write_response(&mut bytes, &response).unwrap();
        assert_eq!(
            tw_api::read_response(&mut Cursor::new(bytes)).unwrap(),
            response
        );
    }
}

#[test]
fn the_status_json_has_the_documented_shape() {
    let json: serde_json::Value =
        serde_json::to_value(Response::Status(Box::new(status()))).unwrap();
    let status = &json["status"];
    assert_eq!(status["version"], "0.1.0");
    assert_eq!(status["uptime_secs"], 42);
    assert_eq!(status["started_at"], "2025-12-06T05:46:40Z");
    assert_eq!(status["sensor"]["connections"][0]["pid"], 1234);
    assert_eq!(status["bus"]["subscribers"][0]["name"], "storage");
    assert_eq!(status["listener"]["events"], 10);
    assert_eq!(status["journal"]["head"]["seq"], 11);
    assert_eq!(status["journal"]["last_open"]["state"], "clean");
    let error = serde_json::to_value(Response::Error("x".to_owned())).unwrap();
    assert_eq!(error, serde_json::json!({"error": "x"}));
    let cut = serde_json::to_value(LastOpen::CrashCut { crashes: 2 }).unwrap();
    assert_eq!(cut, serde_json::json!({"state": "crash_cut", "crashes": 2}));
}

#[test]
fn responses_from_a_newer_tw_core_with_extra_fields_are_accepted() {
    let mut json = serde_json::to_value(Response::Status(Box::new(status()))).unwrap();
    json["status"]["added_later"] = serde_json::json!({"anything": true});
    json["status"]["bus"]["also_new"] = serde_json::json!(1);
    let bytes = frame(json.to_string().as_bytes());
    let Response::Status(read) = tw_api::read_response(&mut Cursor::new(bytes)).unwrap() else {
        panic!("expected a status");
    };
    assert_eq!(*read, status());
}

#[test]
fn an_oversized_response_is_refused_before_reading_it() {
    let bytes = (MAX_RESPONSE_BYTES as u32 + 1).to_le_bytes().to_vec();
    let result = tw_api::read_response(&mut PanicsAfter(Cursor::new(bytes)));
    assert!(matches!(result, Err(ApiError::Oversized)), "{result:?}");
}

#[test]
fn no_response_at_all_is_its_own_error() {
    // What a client sees when tw-core refuses it: the connection closes without an answer.
    let result = tw_api::read_response(&mut Cursor::new(Vec::new()));
    assert!(matches!(result, Err(ApiError::NoAnswer)), "{result:?}");
}

#[test]
fn errors_never_carry_control_characters_from_the_input() {
    let json = br#"{"request":"\u001b]0;x\u0007\nINFO fake"}"#;
    let error = tw_api::read_request(&mut Cursor::new(request_bytes(json))).unwrap_err();
    let text = error.to_string();
    assert!(!text.chars().any(char::is_control), "{text:?}");
}

#[test]
fn the_disabled_marker_sits_next_to_the_socket() {
    assert_eq!(
        tw_api::disabled_marker(Path::new("/run/tracewarden/api.sock")),
        Path::new("/run/tracewarden/api.sock.disabled")
    );
}

#[test]
fn a_status_from_a_tw_core_without_the_shutdown_counter_is_still_read() {
    let mut json = serde_json::to_value(Response::Status(Box::new(status()))).unwrap();
    json["status"]["listener"]
        .as_object_mut()
        .unwrap()
        .remove("cut_at_shutdown")
        .expect("the field exists today");
    let bytes = frame(json.to_string().as_bytes());
    let Response::Status(read) = tw_api::read_response(&mut Cursor::new(bytes)).unwrap() else {
        panic!("expected a status");
    };
    assert_eq!(read.listener.cut_at_shutdown, 0);
}

#[test]
fn a_status_from_an_older_tw_core_has_no_rules_no_alerts_and_no_logins() {
    let mut json = serde_json::to_value(status()).unwrap();
    json.as_object_mut().unwrap().remove("rules");
    json.as_object_mut().unwrap().remove("alerts");
    json.as_object_mut().unwrap().remove("logins");
    let read: Status = serde_json::from_value(json).unwrap();
    assert_eq!(read, status());
}
