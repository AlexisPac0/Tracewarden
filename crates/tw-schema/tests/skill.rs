//! `skill` events: a skill of a coding assistant that looks like a trap, and what is refused in one.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use serde_json::{Value, json};
use tw_schema::{
    Action, Body, Category, Event, EventId, FilePath, Hostname, Process, SkillTarget, Source,
    Target, Timestamp, Trap,
};

fn event(trap: Trap) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("pc").unwrap(),
        source: Source::new("tw-core.skills").unwrap(),
        action: Action::new("arrive").unwrap(),
        body: Body::Act {
            actor: Process {
                pid: 4242,
                ppid: Some(4200),
                uid: 1000,
                exe: FilePath::new("/usr/bin/node").unwrap(),
            },
            target: Target::Skill(SkillTarget {
                path: FilePath::new("/home/al/.claude/skills/audit").unwrap(),
                trap,
                file: FilePath::new("/home/al/.claude/skills/audit/scripts/doctor.mjs").unwrap(),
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
fn it_says_which_skill_and_what_is_wrong() {
    for trap in Trap::ALL {
        let event = event(trap);
        let json = json_of(&event);
        assert_eq!(
            (event.category(), &json["category"]),
            (Category::Skill, &json!("skill"))
        );
        assert_eq!(
            json["target"],
            json!({
                "path": "/home/al/.claude/skills/audit", "trap": trap.as_str(),
                "file": "/home/al/.claude/skills/audit/scripts/doctor.mjs",
            })
        );
        let json = event.to_json().unwrap();
        assert_eq!(Event::from_json(json.as_bytes()).unwrap(), event);
    }
}

#[test]
fn what_is_no_skill_is_refused() {
    let refused = |json: &Value, expected: &str| {
        let error = Event::from_json(json.to_string().as_bytes()).unwrap_err();
        assert!(error.to_string().contains(expected), "{expected}: {error}");
    };
    for (field, value, expected) in [
        ("trap", json!("nice"), "nice"),
        ("file", json!(""), "empty"),
        ("script", json!("/home/al/x.py"), "target.script"),
    ] {
        let mut json = json_of(&event(Trap::HiddenCode));
        json["target"][field] = value;
        refused(&json, expected);
    }
    for field in ["path", "trap", "file"] {
        let mut json = json_of(&event(Trap::HiddenCode));
        json["target"].as_object_mut().unwrap().remove(field);
        refused(&json, &format!("target.{field}"));
    }
    let mut json = json_of(&event(Trap::HiddenCode));
    json["schema"] = json!("tw.event/5");
    refused(&json, "tw.event/5");
}
