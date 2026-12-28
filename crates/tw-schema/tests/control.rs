//! `control` events: a tool runs that lets someone elsewhere use this machine, and what is refused in one.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use serde_json::{Value, json};
use tw_schema::{
    Action, Body, Category, ControlTarget, Event, EventId, FilePath, Hostname, Process, Source,
    Target, Timestamp, ToolName,
};

fn event(is_new: bool, is_found: bool) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("pc").unwrap(),
        source: Source::new("proc.control").unwrap(),
        action: Action::new("run").unwrap(),
        body: Body::Act {
            actor: Process {
                pid: 4242,
                ppid: None,
                uid: 1000,
                exe: FilePath::new(r"C:\Users\al\Downloads\AnyDesk.exe").unwrap(),
            },
            target: Target::Control(ControlTarget {
                tool: ToolName::new("AnyDesk").unwrap(),
                is_new,
                is_found,
            }),
        },
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

fn json_of(event: &Event) -> Value {
    serde_json::from_str(&event.to_json().unwrap()).unwrap()
}

#[test]
fn it_says_which_tool_runs() {
    let new = event(true, false);
    let json = json_of(&new);
    assert_eq!(
        (new.category(), &json["category"]),
        (Category::Control, &json!("control"))
    );
    assert_eq!(json["target"], json!({ "tool": "AnyDesk", "new": true }));
    let found = event(false, true);
    assert_eq!(
        json_of(&found)["target"],
        json!({ "tool": "AnyDesk", "found": true })
    );
    for event in [new, found, event(false, false)] {
        let json = event.to_json().unwrap();
        assert_eq!(Event::from_json(json.as_bytes()).unwrap(), event);
    }
}

#[test]
fn what_no_tool_can_be_is_refused() {
    let refused = |json: &Value, expected: &str| {
        let error = Event::from_json(json.to_string().as_bytes()).unwrap_err();
        assert!(error.to_string().contains(expected), "{expected}: {error}");
    };
    for (field, value, expected) in [
        ("tool", json!(""), "tool"),
        ("tool", json!("Any\u{202e}Desk"), "ASCII letters"),
        ("tool", json!("x".repeat(65)), "the maximum is 64"),
        ("found", json!(false), "it is left out when it is not so"),
        ("exe", json!("/usr/bin/anydesk"), "target.exe"),
    ] {
        let mut json = json_of(&event(true, false));
        json["target"][field] = value;
        refused(&json, expected);
    }
    let mut json = json_of(&event(true, false));
    json["target"].as_object_mut().unwrap().remove("tool");
    refused(&json, "target.tool");
    let mut json = json_of(&event(true, false));
    json["schema"] = json!("tw.event/2");
    refused(&json, "tw.event/2");
}
