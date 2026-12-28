//! `extension` events: a browser has one that it did not have, and what is refused in one.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use serde_json::{Value, json};
use tw_schema::{
    Action, Body, BrowserName, Category, Event, EventId, Extension, ExtensionId, FilePath,
    Hostname, Origin, RawText, Source, Timestamp,
};

fn event(origin: Origin, name: Option<&str>) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("pc").unwrap(),
        source: Source::new("tw-core.extensions").unwrap(),
        action: Action::new("add").unwrap(),
        body: Body::Extension(Extension {
            browser: BrowserName::new("Chrome").unwrap(),
            id: ExtensionId::new("olofoaclkhdiikdimohadghdlmlimoho").unwrap(),
            name: name.map(|name| RawText::new(name).unwrap()),
            origin,
            sees_all: true,
            path: FilePath::new("/home/al/.cache/x").unwrap(),
        }),
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

fn json_of(event: &Event) -> Value {
    serde_json::from_str(&event.to_json().unwrap()).unwrap()
}

#[test]
fn it_says_which_one_and_where_it_comes_from() {
    let folder = event(Origin::Folder, None);
    let json = json_of(&folder);
    assert_eq!(
        (folder.category(), &json["category"], json.get("actor")),
        (Category::Extension, &json!("extension"), None)
    );
    assert_eq!(
        json["target"],
        json!({
            "browser": "Chrome", "id": "olofoaclkhdiikdimohadghdlmlimoho", "origin": "folder", "sees_all": true,
            "path": "/home/al/.cache/x",
        })
    );
    for origin in Origin::ALL {
        let event = event(origin, Some("A \u{202e}name"));
        assert_eq!(json_of(&event)["target"]["origin"], origin.as_str());
        let json = event.to_json().unwrap();
        assert_eq!(Event::from_json(json.as_bytes()).unwrap(), event);
    }
}

#[test]
fn what_no_browser_writes_is_refused() {
    let refused = |json: &Value, expected: &str| {
        let error = Event::from_json(json.to_string().as_bytes()).unwrap_err();
        assert!(error.to_string().contains(expected), "{expected}: {error}");
    };
    for (field, value, expected) in [
        ("id", json!("a b"), "ASCII letters"),
        ("id", json!("x".repeat(129)), "the maximum is 128"),
        ("name", json!("x".repeat(257)), "the maximum is 256"),
        ("origin", json!("nowhere"), "nowhere"),
        ("sees_all", json!(false), "it is left out when it is not so"),
        ("tool", json!("AnyDesk"), "target.tool"),
    ] {
        let mut json = json_of(&event(Origin::Store, Some("x")));
        json["target"][field] = value;
        refused(&json, expected);
    }
    for field in ["id", "browser", "origin", "path"] {
        let mut json = json_of(&event(Origin::Store, Some("x")));
        json["target"].as_object_mut().unwrap().remove(field);
        refused(&json, &format!("target.{field}"));
    }
    let mut json = json_of(&event(Origin::Store, None));
    json["schema"] = json!("tw.event/2");
    refused(&json, "tw.event/2");
}
