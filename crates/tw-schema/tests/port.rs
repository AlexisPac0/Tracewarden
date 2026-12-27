//! `port` events: a program that waits for others, and what is refused in one.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use serde_json::{Value, json};
use tw_schema::{
    Action, Body, Category, Event, EventId, FilePath, Hostname, PortTarget, Process, Protocol,
    Source, Target, Timestamp,
};

fn event(is_new: bool) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("pc").unwrap(),
        source: Source::new("proc.ports").unwrap(),
        action: Action::new("listen").unwrap(),
        body: Body::Act {
            actor: Process {
                pid: 4242,
                ppid: None,
                uid: 1000,
                exe: FilePath::new("/usr/bin/ncat").unwrap(),
            },
            target: Target::Port(PortTarget {
                protocol: Protocol::Tcp,
                address: "0.0.0.0".parse().unwrap(),
                number: 4444,
                is_new,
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
fn it_says_who_waits_and_where() {
    let new = event(true);
    let json = json_of(&new);
    assert_eq!(
        (new.category(), &json["category"]),
        (Category::Port, &json!("port"))
    );
    assert_eq!(json["actor"]["exe"], json!("/usr/bin/ncat"));
    assert_eq!(
        json["target"],
        json!({ "protocol": "tcp", "address": "0.0.0.0", "port_number": 4444, "new": true })
    );
    let known = event(false);
    assert!(json_of(&known)["target"].get("new").is_none());
    for event in [new, known] {
        let json = event.to_json().unwrap();
        assert_eq!(Event::from_json(json.as_bytes()).unwrap(), event);
    }
}

#[test]
fn what_no_port_can_be_is_refused() {
    let refused = |json: &Value, expected: &str| {
        let error = Event::from_json(json.to_string().as_bytes()).unwrap_err();
        assert!(error.to_string().contains(expected), "{expected}: {error}");
    };
    for (field, value, expected) in [
        ("protocol", json!("sctp"), "sctp"),
        (
            "address",
            json!("::ffff:127.0.0.1"),
            "must be written as IPv4",
        ),
        ("port_number", json!(65536), "65536"),
        ("new", json!(false), "it is left out when it is not so"),
        // The place a device is plugged in, not this.
        ("port", json!("1-2"), "target.port"),
    ] {
        let mut json = json_of(&event(true));
        json["target"][field] = value;
        refused(&json, expected);
    }
    for field in ["protocol", "address", "port_number"] {
        let mut json = json_of(&event(true));
        json["target"].as_object_mut().unwrap().remove(field);
        refused(&json, field);
    }
    let mut json = json_of(&event(true));
    json.as_object_mut().unwrap().remove("actor");
    refused(&json, "actor");
    let mut json = json_of(&event(true));
    json["schema"] = json!("tw.event/1");
    refused(&json, "port");
}
