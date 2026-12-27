//! `connection` events: a program that goes to another machine, and what is refused in one.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use serde_json::{Value, json};
use tw_schema::{
    Action, Body, Category, ConnectionTarget, Event, EventId, FilePath, Hostname, Process,
    Protocol, Source, Target, Timestamp,
};

fn event(is_new: bool) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("pc").unwrap(),
        source: Source::new("ebpf.connect").unwrap(),
        action: Action::new("connect").unwrap(),
        body: Body::Act {
            actor: Process {
                pid: 4242,
                ppid: Some(1),
                uid: 1000,
                exe: FilePath::new("/usr/bin/python3.14").unwrap(),
            },
            target: Target::Connection(ConnectionTarget {
                protocol: Protocol::Tcp,
                program: FilePath::new("/home/al/.config/x/agent.py").unwrap(),
                ip: "203.0.113.7".parse().unwrap(),
                port: 443,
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
fn it_says_who_goes_and_where() {
    let new = event(true);
    let json = json_of(&new);
    assert_eq!(
        (new.category(), &json["category"]),
        (Category::Connection, &json!("connection"))
    );
    assert_eq!(json["actor"]["exe"], json!("/usr/bin/python3.14"));
    assert_eq!(
        json["target"],
        json!({
            "protocol": "tcp", "program": "/home/al/.config/x/agent.py",
            "remote_ip": "203.0.113.7", "remote_port": 443, "new": true
        })
    );
    let known = event(false);
    assert!(json_of(&known)["target"].get("new").is_none());
    for event in [new, known] {
        let json = event.to_json().unwrap();
        assert_eq!(Event::from_json(json.as_bytes()).unwrap(), event);
    }
}

#[test]
fn what_no_connection_can_be_is_refused() {
    let refused = |json: &Value, expected: &str| {
        let error = Event::from_json(json.to_string().as_bytes()).unwrap_err();
        assert!(error.to_string().contains(expected), "{expected}: {error}");
    };
    for (field, value, expected) in [
        ("protocol", json!("sctp"), "sctp"),
        (
            "remote_ip",
            json!("::ffff:203.0.113.7"),
            "must be written as IPv4",
        ),
        ("remote_port", json!(65536), "65536"),
        ("program", json!(""), "path"),
        ("new", json!(false), "it is left out when it is not so"),
        // Where a program waits, not where it goes.
        ("port_number", json!(80), "target.port_number"),
        ("script", json!("/x"), "target.script"),
    ] {
        let mut json = json_of(&event(true));
        json["target"][field] = value;
        refused(&json, expected);
    }
    for field in ["protocol", "program", "remote_ip", "remote_port"] {
        let mut json = json_of(&event(true));
        json["target"].as_object_mut().unwrap().remove(field);
        refused(&json, field);
    }
    let mut json = json_of(&event(true));
    json.as_object_mut().unwrap().remove("actor");
    refused(&json, "actor");
    let mut json = json_of(&event(true));
    json["schema"] = json!("tw.event/1");
    refused(&json, "connection");
}
