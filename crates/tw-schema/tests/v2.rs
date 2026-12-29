//! `tw.event/2` and those after it: log events, a parent pid that may be null, text that is not UTF-8, and `tw.event/1`
//! events that stay readable.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use serde_json::{Value, json};
use tw_schema::{
    Action, Argv, Body, Category, Event, EventId, FilePath, Hostname, LogRecord, Process,
    ProcessTarget, RawText, SCHEMA_VERSION, Source, Start, Target, Timestamp,
};

/// A `tw.event/1` event, as written by builds before `tw.event/2`.
const V1_EVENT: &str = r#"{"schema":"tw.event/1","id":"01JF7Q2X9M4K8T3V5B6N0P1R2S",
"time":"2026-12-05T15:51:02.481Z","host":"fedora-laptop","source":"ebpf.exec",
"category":"process","action":"exec",
"actor":{"pid":4182,"ppid":4120,"uid":1000,"exe":"/usr/bin/bash"},
"target":{"exe":"/tmp/.x/run","argv":["/tmp/.x/run","-d"]},"container":null,"caused_by":null}"#;

fn header(source: &str, action: &str, body: Body) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::from_unix_nanos(1_796_485_862_481_123_456).unwrap(),
        host: Hostname::new("srv-01").unwrap(),
        source: Source::new(source).unwrap(),
        action: Action::new(action).unwrap(),
        body,
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

/// A process event whose parent pid the source did not record.
fn exec_without_ppid() -> Event {
    header(
        "ebpf.exec",
        "exec",
        Body::Act {
            actor: Process {
                pid: 812,
                ppid: None,
                uid: 0,
                exe: FilePath::new("/usr/sbin/sshd").unwrap(),
            },
            target: Target::Process(ProcessTarget {
                exe: FilePath::new("/bin/sh").unwrap(),
                argv: Argv::truncating(["/bin/sh"]),
                start: Start::default(),
            }),
        },
    )
}

fn log_of(record: impl Into<Vec<u8>>) -> Event {
    header(
        "tw-sensor.journald",
        "record",
        Body::Log(LogRecord::new(RawText::new(record).unwrap())),
    )
}

fn json_of(event: &Event) -> Value {
    serde_json::from_str(&event.to_json().unwrap()).unwrap()
}

fn round_trip(event: &Event) -> Event {
    Event::from_json(event.to_json().unwrap().as_bytes()).unwrap()
}

fn assert_refused(value: &Value, expected: &str) {
    match Event::from_json(value.to_string().as_bytes()) {
        Ok(event) => panic!("decoding should fail, got {event:?}"),
        Err(error) => {
            let message = error.to_string();
            assert!(
                message.contains(expected),
                "expected {expected:?} in {message:?}"
            );
        }
    }
}

// ------------------------------------------------------------ versions

#[test]
fn this_build_writes_tw_event_4() {
    assert_eq!(SCHEMA_VERSION, "tw.event/4");
    let json = log_of("{}").to_json().unwrap();
    assert!(json.starts_with(r#"{"schema":"tw.event/4","#), "{json}");
}

#[test]
fn a_tw_event_1_event_is_still_read_and_written_as_the_latest() {
    let event = Event::from_json(V1_EVENT.as_bytes()).unwrap();
    assert_eq!(event.actor().unwrap().ppid, Some(4120));
    assert_eq!(event.category(), Category::Process);

    let mut expected: Value = serde_json::from_str(V1_EVENT).unwrap();
    expected["schema"] = json!("tw.event/4");
    assert_eq!(json_of(&event), expected);
}

#[test]
fn tw_event_1_keeps_its_own_rules() {
    let mut v1: Value = serde_json::from_str(V1_EVENT).unwrap();
    v1["actor"]["ppid"] = Value::Null;
    assert_refused(&v1, "actor.ppid");
    v1["actor"].as_object_mut().unwrap().remove("ppid");
    assert_refused(&v1, "actor.ppid");

    // The category that came with version 2 does not exist in version 1.
    let mut v1_log = json_of(&log_of("{}"));
    v1_log["schema"] = json!("tw.event/1");
    assert_refused(&v1_log, "category `log` is not part of tw.event/1");
}

#[test]
fn each_version_keeps_the_secrets_it_had() {
    // A parent that is not known is one of its rules, and so are the secrets it had.
    let mut v2 = json_of(&log_of("{}"));
    v2["schema"] = json!("tw.event/2");
    assert!(Event::from_json(v2.to_string().as_bytes()).is_ok());
    for (secret, since) in [
        ("browser", 2),
        ("microphone", 2),
        ("keyboard", 3),
        ("screen", 3),
        ("clipboard", 3),
        ("ai_token", 4),
        ("wallet", 4),
        ("session", 4),
        ("decoy", 4),
    ] {
        let mut event = json!({
            "schema": "tw.event/4", "id": "01JF7Q2X9M4K8T3V5B6N0P1R2S", "time": "2026-12-27T15:51:02Z", "host": "pc",
            "source": "test", "category": "file", "action": "open",
            "actor": {"pid": 42, "ppid": null, "uid": 1000, "exe": "/usr/bin/x"},
            "target": {"path": "/dev/input/event1", "secret": secret}, "container": null, "caused_by": null
        });
        let read = Event::from_json(event.to_string().as_bytes()).unwrap();
        assert_eq!(json_of(&read), event);
        for version in 2..4 {
            event["schema"] = json!(format!("tw.event/{version}"));
            if version < since {
                assert_refused(&event, "came with a later version");
            } else {
                assert!(Event::from_json(event.to_string().as_bytes()).is_ok());
            }
        }
    }
}

#[test]
fn a_script_and_seals_came_with_tw_event_3() {
    let seal = json!({"path": "/home/a/keys.py", "sha256": "07".repeat(32)});
    let whole = json!({
        "schema": "tw.event/4", "id": "01JF7Q2X9M4K8T3V5B6N0P1R2S", "time": "2026-12-28T08:00:00Z", "host": "pc",
        "source": "test", "category": "file", "action": "open",
        "actor": {"pid": 42, "ppid": 1, "uid": 1000, "exe": "/usr/bin/python3.14"},
        "target": {"path": "/dev/snd/pcmC0D0c", "secret": "microphone", "script": "/home/a/keys.py"},
        "container": null, "caused_by": null, "seals": [seal]
    });
    let read = Event::from_json(whole.to_string().as_bytes()).unwrap();
    assert_eq!(json_of(&read), whole);
    let mut v2 = whole.clone();
    v2["schema"] = json!("tw.event/2");
    assert_refused(&v2, "`seals`");
    v2["seals"] = json!([]);
    assert_refused(&v2, "`target.script`");
    v2["target"].as_object_mut().unwrap().remove("script");
    assert!(Event::from_json(v2.to_string().as_bytes()).is_ok());
    let mut many = whole.clone();
    many["seals"] = json!(vec![seal; 5]);
    assert_refused(&many, "`seals`");
    let mut bad = whole;
    bad["seals"][0]["sha256"] = json!("abc");
    assert_refused(&bad, "sha256");
}

#[test]
fn an_unknown_version_names_the_known_ones() {
    let mut value = json_of(&log_of("{}"));
    value["schema"] = json!("tw.event/5");
    assert_refused(
        &value,
        r#"unsupported event schema "tw.event/5", this build reads "tw.event/1" to "tw.event/4""#,
    );
}

// ------------------------------------------------------------ the parent pid

#[test]
fn an_unknown_parent_pid_is_written_as_null() {
    let event = exec_without_ppid();
    assert_eq!(json_of(&event)["actor"]["ppid"], Value::Null);
    assert_eq!(round_trip(&event), event);

    // One spelling: the writer always writes the key, so a missing key is refused.
    let mut absent = json_of(&event);
    absent["actor"].as_object_mut().unwrap().remove("ppid");
    assert_refused(&absent, "category `process` requires `actor.ppid`");
}

// ------------------------------------------------------------ log events

#[test]
fn a_log_event_has_no_actor_and_keeps_its_record_as_is() {
    let record = r#"{"MESSAGE":"Failed password for root from 203.0.113.7 port 51234 ssh2"}"#;
    let event = log_of(record);
    assert_eq!(event.category(), Category::Log);
    assert_eq!(event.actor(), None);
    assert_eq!(event.target(), None);

    let json = json_of(&event);
    assert_eq!(json["category"], json!("log"));
    assert_eq!(json["target"], json!({ "record": record }));
    assert!(json.get("actor").is_none(), "{json}");
    assert_eq!(round_trip(&event), event);
}

#[test]
fn only_log_events_go_without_an_actor() {
    let mut log_with_actor = json_of(&log_of("{}"));
    log_with_actor["actor"] = json!({"pid": 1, "ppid": null, "uid": 0, "exe": "/x"});
    assert_refused(&log_with_actor, "`actor` is not allowed for category `log`");

    let mut exec_without_actor = json_of(&exec_without_ppid());
    exec_without_actor.as_object_mut().unwrap().remove("actor");
    assert_refused(&exec_without_actor, "category `process` requires `actor`");
}

#[test]
fn fields_of_another_category_are_refused() {
    let mut log_with_path = json_of(&log_of("{}"));
    log_with_path["target"]["path"] = json!("/etc/shadow");
    assert_refused(
        &log_with_path,
        "`target.path` is not allowed for category `log`",
    );

    let mut exec_with_record = json_of(&exec_without_ppid());
    exec_with_record["target"]["record"] = json!("{}");
    assert_refused(
        &exec_with_record,
        "`target.record` is not allowed for category `process`",
    );
}

#[test]
fn a_text_record_too_long_is_cut_on_a_character() {
    // "€" is 3 bytes and the limit is not a multiple of 3: a cut at the limit splits one.
    let long = "€".repeat(RawText::MAX_LEN);
    let record = LogRecord::truncating(long.clone());
    assert_eq!(record.original_bytes(), Some(long.len() as u64));
    let kept = record.record().as_str().expect("the record stays text");
    assert_eq!(kept.len(), RawText::MAX_LEN / 3 * 3);
    assert!(long.starts_with(kept));

    let event = header("tw-sensor.journald", "record", Body::Log(record));
    let json = json_of(&event);
    assert_eq!(json["target"]["record_original_bytes"], json!(long.len()));
    assert_eq!(round_trip(&event), event);

    assert_eq!(LogRecord::truncating("{}").original_bytes(), None);
}

#[test]
fn a_record_that_is_not_utf8_is_cut_on_a_byte() {
    // Text up to the limit and beyond, with one invalid byte at the very end: the record as a
    // whole is not UTF-8, so the cut falls at exactly the limit, even inside a "€".
    let mut raw = "€".repeat(RawText::MAX_LEN).into_bytes();
    raw.push(0xff);
    let record = LogRecord::truncating(raw.clone());
    assert_eq!(record.record().as_bytes(), &raw[..RawText::MAX_LEN]);
    assert_eq!(record.original_bytes(), Some(raw.len() as u64));
    assert_eq!(record.record().as_str(), None);

    let event = header("tw-sensor.journald", "record", Body::Log(record));
    let json = json_of(&event);
    assert!(json["target"]["record"].is_array());
    assert_eq!(json["target"]["record_original_bytes"], json!(raw.len()));
    assert_eq!(round_trip(&event), event);
}

/// A log event claiming that `record` is what was kept of `original` bytes.
fn claimed_cut(record: Value, original: usize) -> Value {
    let mut value = json_of(&log_of("{}"));
    value["target"]["record"] = record;
    value["target"]["record_original_bytes"] = json!(original);
    value
}

/// `len` bytes that are not UTF-8, in their JSON spelling.
fn not_utf8(len: usize) -> Value {
    json!(vec![0xffu8; len])
}

#[test]
fn a_cut_record_must_be_what_the_cut_leaves() {
    const MAX: usize = RawText::MAX_LEN;
    let refused = "record truncation metadata is inconsistent";
    let text = |len: usize| json!("a".repeat(len));

    // Nothing was cut: the original is not longer than the record.
    assert_refused(&claimed_cut(text(2), 2), refused);
    // A cut only happens past the limit, so a short original cannot claim one.
    assert_refused(&claimed_cut(text(10), 100), refused);
    assert_refused(&claimed_cut(text(MAX - 1), MAX), refused);
    // Past the limit, the cut keeps exactly the limit, or backs off over at most 3 bytes of a
    // character when the record is text.
    assert_refused(&claimed_cut(text(10), MAX + 100), refused);
    assert_refused(&claimed_cut(text(MAX - 4), MAX + 100), refused);
    assert_refused(&claimed_cut(not_utf8(MAX - 1), MAX + 100), refused);

    for kept in [text(MAX), text(MAX - 3), text(MAX - 1), not_utf8(MAX)] {
        let value = claimed_cut(kept, MAX + 100);
        let event = Event::from_json(value.to_string().as_bytes()).unwrap();
        assert_eq!(round_trip(&event), event);
    }
}

// ------------------------------------------------------------ text that is not UTF-8

#[test]
fn a_record_that_is_not_utf8_is_kept_byte_for_byte() {
    let raw = b"{\"MESSAGE\":\"r\xffoot\xc3\"}";
    let event = log_of(raw.to_vec());
    // Written the way journalctl writes such a field: an array of byte values.
    assert_eq!(
        json_of(&event)["target"]["record"],
        json!(raw.iter().map(|&b| u64::from(b)).collect::<Vec<_>>())
    );
    let decoded = round_trip(&event);
    assert_eq!(decoded, event);
    let Body::Log(record) = &decoded.body else {
        panic!("expected a log event");
    };
    assert_eq!(record.record().as_bytes(), raw);
    assert_eq!(record.record().as_str(), None);
}

#[test]
fn text_has_one_spelling() {
    // Valid UTF-8 must be written as a string, never as an array of bytes.
    let mut value = json_of(&log_of("{}"));
    value["target"]["record"] = json!([123, 125]);
    assert_refused(&value, "valid UTF-8 must be written as a string");

    value["target"]["record"] = json!([256]);
    assert_refused(&value, "256");
    value["target"]["record"] = json!([-1]);
    assert_refused(&value, "-1");
}

#[test]
fn raw_text_has_a_size_limit_in_both_spellings() {
    assert!(RawText::new(vec![b'a'; RawText::MAX_LEN]).is_ok());
    assert!(RawText::new(vec![b'a'; RawText::MAX_LEN + 1]).is_err());
    assert!(RawText::new(vec![0xff; RawText::MAX_LEN + 1]).is_err());

    let mut value = json_of(&log_of("{}"));
    value["target"]["record"] = json!(vec![0xff_u8; RawText::MAX_LEN + 1]);
    assert_refused(&value, &format!("{}", RawText::MAX_LEN));
    value["target"]["record"] = json!("a".repeat(RawText::MAX_LEN + 1));
    assert_refused(&value, &format!("{}", RawText::MAX_LEN));
}
