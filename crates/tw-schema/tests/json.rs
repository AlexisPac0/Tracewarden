//! JSON encoding of events: round trips and every way decoding must refuse input. What
//! `tw.event/2` added, and reading `tw.event/1`, are tested in `v2.rs`.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use serde_json::{Value, json};
use tw_schema::{
    Action, Argv, ArgvTruncation, Body, Category, Container, ContainerId, Event, EventId, FilePath,
    FileTarget, Hostname, Process, ProcessTarget, Secret, Source, Start, Target, Timestamp,
};

/// The example from docs/ARCHITECTURE.md, verbatim.
const ARCHITECTURE_EXAMPLE: &str = r#"{
  "schema": "tw.event/6",
  "id": "01JF7Q2X9M4K8T3V5B6N0P1R2S",
  "time": "2026-12-05T15:51:02.481Z",
  "host": "fedora-laptop",
  "source": "ebpf.exec",
  "category": "process",
  "action": "exec",
  "actor": { "pid": 4182, "ppid": 4120, "uid": 1000, "exe": "/usr/bin/bash" },
  "target": { "exe": "/tmp/.x/run", "argv": ["/tmp/.x/run", "-d"] },
  "container": null,
  "caused_by": "01JF7Q2W3A8C6E2G4J7K9N1Q3S"
}"#;

fn example() -> Value {
    serde_json::from_str(ARCHITECTURE_EXAMPLE).unwrap()
}

/// Decodes a JSON value and returns the error message, failing if decoding succeeds.
fn decode_error(value: &Value) -> String {
    match Event::from_json(value.to_string().as_bytes()) {
        Ok(event) => panic!("decoding should fail, got {event:?}"),
        Err(error) => error.to_string(),
    }
}

fn assert_error_contains(value: &Value, expected: &str) {
    let message = decode_error(value);
    assert!(
        message.contains(expected),
        "expected an error containing {expected:?}, got {message:?}"
    );
}

fn full_event() -> Event {
    let argv = Argv::truncating(["/bin/sh", "-c", &"P".repeat(5000)]);
    assert!(argv.is_truncated());
    Event {
        id: EventId::generate(),
        time: Timestamp::from_unix_nanos(1_796_485_862_481_123_456).unwrap(),
        host: Hostname::new("srv-01.example.internal").unwrap(),
        source: Source::new("ebpf.exec").unwrap(),
        action: Action::new("exec").unwrap(),
        body: Body::Act {
            actor: Process {
                pid: 4182,
                ppid: Some(1),
                uid: 0,
                exe: FilePath::new("/usr/bin/runc").unwrap(),
            },
            target: Target::Process(ProcessTarget {
                exe: FilePath::new("/bin/sh").unwrap(),
                argv,
                start: Start::default(),
            }),
        },
        container: Some(Container {
            id: ContainerId::new("4f2a9c1e8b7d").unwrap(),
        }),
        caused_by: Some(EventId::generate()),
        seals: Vec::new(),
    }
}

fn set_target(event: &mut Event, new: Target) {
    let Body::Act { target, .. } = &mut event.body else {
        panic!("expected an event with a target");
    };
    *target = new;
}

// ---------------------------------------------------------------- round trips

#[test]
fn architecture_example_decodes_and_encodes_back_identically() {
    let event = Event::from_json(ARCHITECTURE_EXAMPLE.as_bytes()).unwrap();

    assert_eq!(event.category(), Category::Process);
    assert_eq!(event.id.to_string(), "01JF7Q2X9M4K8T3V5B6N0P1R2S");
    assert_eq!(event.host.as_str(), "fedora-laptop");
    assert_eq!(event.actor().unwrap().pid, 4182);
    assert_eq!(event.container, None);
    let Some(Target::Process(target)) = event.target() else {
        panic!("expected a process target");
    };
    assert_eq!(target.exe.as_str(), "/tmp/.x/run");
    assert_eq!(target.argv.args().len(), 2);
    assert!(!target.argv.is_truncated());

    let encoded: Value = serde_json::from_str(&event.to_json().unwrap()).unwrap();
    assert_eq!(encoded, example());
}

#[test]
fn schema_is_written_first() {
    let encoded = Event::from_json(ARCHITECTURE_EXAMPLE.as_bytes())
        .unwrap()
        .to_json()
        .unwrap();
    assert!(
        encoded.starts_with(r#"{"schema":"tw.event/6","#),
        "{encoded}"
    );
}

#[test]
fn full_event_round_trips() {
    let event = full_event();
    let decoded = Event::from_json(event.to_json().unwrap().as_bytes()).unwrap();
    assert_eq!(decoded, event);
}

#[test]
fn truncation_fields_appear_only_when_argv_was_cut() {
    let encoded: Value = serde_json::from_str(&full_event().to_json().unwrap()).unwrap();
    assert_eq!(encoded["target"]["argv_truncated"], json!(true));
    assert_eq!(encoded["target"]["argv_original_count"], json!(3));
    assert_eq!(
        encoded["target"]["argv_original_bytes"],
        json!(7 + 2 + 5000)
    );

    let plain = example();
    let target = plain["target"].as_object().unwrap();
    assert!(!target.contains_key("argv_truncated"));
    assert!(!target.contains_key("argv_original_count"));
}

#[test]
fn file_event_round_trips() {
    let mut event = full_event();
    event.action = Action::new("open_write").unwrap();
    set_target(
        &mut event,
        Target::File(FileTarget {
            path: FilePath::new("/etc/shadow").unwrap(),
            secret: None,
            scrambled: false,
            script: None,
            assistant: None,
        }),
    );
    assert_eq!(event.category(), Category::File);

    let json = event.to_json().unwrap();
    let encoded: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(encoded["category"], json!("file"));
    assert_eq!(encoded["target"], json!({ "path": "/etc/shadow" }));
    assert_eq!(Event::from_json(json.as_bytes()).unwrap(), event);
}

#[test]
fn a_file_says_what_it_holds_since_version_2() {
    let mut event = full_event();
    for secret in Secret::ALL {
        set_target(
            &mut event,
            Target::File(FileTarget {
                path: FilePath::new("/home/alice/x").unwrap(),
                secret: Some(secret),
                scrambled: false,
                script: None,
                assistant: None,
            }),
        );
        let json = event.to_json().unwrap();
        let mut encoded: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(encoded["target"]["secret"], json!(secret.as_str()));
        assert_eq!(Event::from_json(json.as_bytes()).unwrap(), event);
        encoded["schema"] = json!("tw.event/1");
        let error = Event::from_json(encoded.to_string().as_bytes()).unwrap_err();
        assert!(error.to_string().contains("target.secret"), "{error}");
    }
    let mut unknown = example();
    unknown["target"]["secret"] = json!("browser");
    let error = Event::from_json(unknown.to_string().as_bytes()).unwrap_err();
    assert!(
        error.to_string().contains("target.secret"),
        "of a process: {error}"
    );
}

#[test]
fn a_scrambled_file_says_so_and_any_other_says_nothing() {
    let mut event = full_event();
    set_target(
        &mut event,
        Target::File(FileTarget {
            path: FilePath::new("/home/alice/photo.jpg").unwrap(),
            secret: None,
            scrambled: true,
            script: None,
            assistant: None,
        }),
    );
    let json = event.to_json().unwrap();
    let mut encoded: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        encoded["target"],
        json!({ "path": "/home/alice/photo.jpg", "scrambled": true })
    );
    assert_eq!(Event::from_json(json.as_bytes()).unwrap(), event);
    // One way to say each thing.
    encoded["target"]["scrambled"] = json!(false);
    let error = Event::from_json(encoded.to_string().as_bytes()).unwrap_err();
    assert!(error.to_string().contains("target.scrambled"), "{error}");
    encoded["target"]["scrambled"] = json!(true);
    encoded["schema"] = json!("tw.event/1");
    assert!(Event::from_json(encoded.to_string().as_bytes()).is_err());
}

#[test]
fn hostile_text_survives_a_round_trip_unchanged() {
    let mut event = full_event();
    let name = "/tmp/a\nb\u{1b}[31m\u{0}\u{202e}c";
    set_target(
        &mut event,
        Target::File(FileTarget {
            path: FilePath::new(name).unwrap(),
            secret: None,
            scrambled: false,
            script: None,
            assistant: None,
        }),
    );
    let json = event.to_json().unwrap();
    // JSON escapes control characters, so the encoded line stays one line.
    assert!(!json.contains('\n'));
    assert_eq!(Event::from_json(json.as_bytes()).unwrap(), event);
}

#[test]
fn empty_argv_is_accepted() {
    let mut value = example();
    value["target"]["argv"] = json!([]);
    let event = Event::from_json(value.to_string().as_bytes()).unwrap();
    let Some(Target::Process(target)) = event.target() else {
        panic!("expected a process target");
    };
    assert!(target.argv.args().is_empty());
}

#[test]
fn time_with_an_offset_is_normalised_to_utc() {
    let mut value = example();
    value["time"] = json!("2026-12-05T16:51:02.481+01:00");
    let event = Event::from_json(value.to_string().as_bytes()).unwrap();
    let encoded: Value = serde_json::from_str(&event.to_json().unwrap()).unwrap();
    assert_eq!(encoded["time"], json!("2026-12-05T15:51:02.481Z"));
}

#[test]
fn explicit_false_truncation_flag_is_accepted_and_omitted_on_output() {
    let mut value = example();
    value["target"]["argv_truncated"] = json!(false);
    let event = Event::from_json(value.to_string().as_bytes()).unwrap();
    let encoded: Value = serde_json::from_str(&event.to_json().unwrap()).unwrap();
    assert_eq!(encoded, example());
}

// ---------------------------------------------------------------- schema version

#[test]
fn another_schema_version_is_rejected_clearly() {
    let mut value = example();
    value["schema"] = json!("tw.event/9");
    assert_error_contains(
        &value,
        r#"unsupported event schema "tw.event/9", this build reads "tw.event/1" to "tw.event/6""#,
    );
}

#[test]
fn missing_schema_is_rejected() {
    let mut value = example();
    value.as_object_mut().unwrap().remove("schema");
    assert_error_contains(&value, "missing field `schema`");
}

#[test]
fn schema_error_does_not_echo_hostile_input() {
    let mut value = example();
    value["schema"] = json!(format!("\u{1b}[2J\n{}", "x".repeat(10_000)));
    let message = decode_error(&value);
    assert!(
        message.len() < 200,
        "message too long: {} bytes",
        message.len()
    );
    assert!(
        !message.contains('\u{1b}'),
        "raw escape character in {message:?}"
    );
    assert!(!message.contains('\n'), "raw newline in {message:?}");
}

// ---------------------------------------------------------------- size limits

#[test]
fn oversized_fields_are_rejected_with_the_field_name() {
    let cases = [
        (
            "host",
            json!("h".repeat(254)),
            "`host` is 254 bytes long, the maximum is 253",
        ),
        (
            "source",
            json!("s".repeat(65)),
            "`source` is 65 bytes long, the maximum is 64",
        ),
        (
            "action",
            json!("a".repeat(33)),
            "`action` is 33 bytes long, the maximum is 32",
        ),
    ];
    for (field, oversized, expected) in cases {
        let mut value = example();
        value[field] = oversized;
        assert_error_contains(&value, expected);
    }

    let mut value = example();
    value["actor"]["exe"] = json!(format!("/{}", "p".repeat(4096)));
    assert_error_contains(&value, "`path` is 4097 bytes long, the maximum is 4096");

    let mut value = example();
    value["target"]["argv"] = json!(["ok", "a".repeat(4097)]);
    assert_error_contains(
        &value,
        "`argv item` is 4097 bytes long, the maximum is 4096",
    );

    let mut value = example();
    value["container"] = json!({ "id": "c".repeat(129) });
    assert_error_contains(
        &value,
        "`container.id` is 129 bytes long, the maximum is 128",
    );
}

#[test]
fn too_many_arguments_are_rejected() {
    let mut value = example();
    value["target"]["argv"] = json!(vec!["x"; 257]);
    assert_error_contains(&value, "`argv` has more than 256 items");
}

#[test]
fn argv_over_the_total_budget_is_rejected() {
    let mut value = example();
    value["target"]["argv"] = json!(vec!["a".repeat(4096); 9]);
    assert_error_contains(&value, "`argv` is 36864 bytes long, the maximum is 32768");
}

// ---------------------------------------------------------------- strict parsing

#[test]
fn unknown_fields_are_rejected_at_every_level() {
    let mut top = example();
    top["extra"] = json!(1);
    assert_error_contains(&top, "unknown field `extra`");

    let mut actor = example();
    actor["actor"]["euid"] = json!(0);
    assert_error_contains(&actor, "unknown field `euid`");

    let mut target = example();
    target["target"]["cwd"] = json!("/tmp");
    assert_error_contains(&target, "unknown field `cwd`");

    let mut container = example();
    container["container"] = json!({ "id": "abc", "privileged": true });
    assert_error_contains(&container, "unknown field `privileged`");
}

#[test]
fn duplicate_keys_are_rejected() {
    // Two readers that keep the first or the last value would see two different events.
    let json = ARCHITECTURE_EXAMPLE.replacen(
        r#""schema": "tw.event/6","#,
        r#""schema": "tw.event/6", "host": "decoy","#,
        1,
    );
    let message = Event::from_json(json.as_bytes()).unwrap_err().to_string();
    assert!(message.contains("duplicate field `host`"), "{message}");
}

#[test]
fn unknown_category_is_rejected() {
    let mut value = example();
    value["category"] = json!("telepathy");
    assert_error_contains(&value, "unknown variant `telepathy`");
}

#[test]
fn category_and_target_must_agree() {
    let mut process_with_path = example();
    process_with_path["target"]["path"] = json!("/etc/shadow");
    assert_error_contains(
        &process_with_path,
        "`target.path` is not allowed for category `process`",
    );

    let mut process_without_argv = example();
    process_without_argv["target"] = json!({ "exe": "/bin/ls" });
    assert_error_contains(
        &process_without_argv,
        "category `process` requires `target.argv`",
    );

    let mut file_with_exe = example();
    file_with_exe["category"] = json!("file");
    assert_error_contains(
        &file_with_exe,
        "`target.exe` is not allowed for category `file`",
    );

    let mut file_without_path = example();
    file_without_path["category"] = json!("file");
    file_without_path["target"] = json!({});
    assert_error_contains(&file_without_path, "category `file` requires `target.path`");
}

#[test]
fn truncation_fields_must_be_complete_and_consistent() {
    let mut orphan = example();
    orphan["target"]["argv_original_count"] = json!(10);
    assert_error_contains(&orphan, "argv truncation metadata is inconsistent");

    let mut flag_only = example();
    flag_only["target"]["argv_truncated"] = json!(true);
    assert_error_contains(&flag_only, "argv truncation metadata is inconsistent");

    let mut nothing_cut = example();
    nothing_cut["target"]["argv_truncated"] = json!(true);
    nothing_cut["target"]["argv_original_count"] = json!(2);
    nothing_cut["target"]["argv_original_bytes"] = json!(13);
    assert_error_contains(&nothing_cut, "nothing was cut");

    let mut valid = example();
    valid["target"]["argv_truncated"] = json!(true);
    valid["target"]["argv_original_count"] = json!(400);
    valid["target"]["argv_original_bytes"] = json!(2_000_000);
    let event = Event::from_json(valid.to_string().as_bytes()).unwrap();
    let Some(Target::Process(target)) = event.target() else {
        panic!("expected a process target");
    };
    assert_eq!(
        target.argv.truncation(),
        Some(ArgvTruncation::new(400, 2_000_000))
    );
}

#[test]
fn invalid_ids_and_times_are_rejected() {
    let mut bad_id = example();
    bad_id["id"] = json!("not-a-ulid");
    assert_error_contains(&bad_id, "event ID is not a valid ULID");

    let mut bad_cause = example();
    bad_cause["caused_by"] = json!("01JF7Q2W3A8C6E2G4J7L9N1Q3"); // 25 characters
    assert_error_contains(&bad_cause, "event ID is not a valid ULID");

    let mut bad_time = example();
    bad_time["time"] = json!("yesterday");
    assert_error_contains(&bad_time, "`time` is not a valid RFC 3339 timestamp");

    let mut no_offset = example();
    no_offset["time"] = json!("2026-12-05T15:51:02.481"); // ambiguous without an offset
    assert_error_contains(&no_offset, "`time` is not a valid RFC 3339 timestamp");
}

#[test]
fn wrong_types_are_rejected() {
    let mut negative_pid = example();
    negative_pid["actor"]["pid"] = json!(-1);
    assert_error_contains(&negative_pid, "invalid value: integer `-1`");

    let mut argv_string = example();
    argv_string["target"]["argv"] = json!("/tmp/.x/run -d");
    assert_error_contains(&argv_string, "invalid type: string");
}

#[test]
fn malformed_json_is_rejected() {
    assert!(Event::from_json(b"{").is_err());
    assert!(Event::from_json(b"").is_err());
    assert!(Event::from_json(&[0xff, 0xfe]).is_err());
    // serde_json refuses nesting deeper than 128 levels instead of overflowing the stack.
    let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
    let nested = ARCHITECTURE_EXAMPLE.replacen(
        r#""container": null"#,
        &format!(r#""container": {deep}"#),
        1,
    );
    assert!(Event::from_json(nested.as_bytes()).is_err());
}
