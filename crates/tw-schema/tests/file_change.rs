//! `file_change` events: a watched file found changed, by nobody known.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use serde_json::{Value, json};
use tw_schema::alert::Sha256;
use tw_schema::{
    Action, Body, Category, Change, Event, EventId, FileChange, FileKind, FileMode, FilePath,
    FileState, Hostname, Privilege, Source, Timestamp,
};

fn state(hash: u8) -> FileState {
    FileState {
        kind: FileKind::File,
        sha256: Some(Sha256::from_bytes([hash; 32])),
        size: 1234,
        mode: FileMode::new(0o100_644),
        uid: 0,
        gid: 0,
    }
}

fn event(change: Change) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("srv-01").unwrap(),
        source: Source::new("scan.files").unwrap(),
        action: Action::new(change.action()).unwrap(),
        body: Body::FileChange(FileChange {
            path: FilePath::new("/etc/passwd").unwrap(),
            change,
            privilege: None,
        }),
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

fn json_of(event: &Event) -> Value {
    serde_json::from_str(&event.to_json().unwrap()).unwrap()
}

#[track_caller]
fn assert_refused(value: &Value, expected: &str) {
    let error = Event::from_json(value.to_string().as_bytes()).unwrap_err();
    assert!(error.to_string().contains(expected), "{error}");
}

#[test]
fn a_change_says_what_the_file_was_and_is_and_names_nobody() {
    let modified = Change::Modified {
        before: state(0xab),
        after: state(0xcd),
    };
    let event = event(modified);
    assert_eq!(event.category(), Category::FileChange);
    assert_eq!((event.actor(), event.target()), (None, None));
    let json = json_of(&event);
    assert_eq!(json["category"], json!("file_change"));
    assert!(json.get("actor").is_none());
    let side = |hash: &str| {
        json!({
            "kind": "file", "sha256": hash.repeat(32), "size": 1234, "mode": "0644",
            "uid": 0, "gid": 0,
        })
    };
    assert_eq!(
        json["target"],
        json!({ "path": "/etc/passwd", "before": side("ab"), "after": side("cd") })
    );
    assert_eq!(
        Event::from_json(json.to_string().as_bytes()).unwrap(),
        event
    );
}

#[test]
fn every_change_comes_back_the_same_and_has_its_action() {
    let other = |change: fn(&mut FileState)| {
        let mut after = state(1);
        change(&mut after);
        Change::Modified {
            before: state(1),
            after,
        }
    };
    for (change, action) in [
        (Change::Created { after: state(1) }, "create"),
        (Change::Deleted { before: state(1) }, "delete"),
        (other(|_| ()), "rewrite"),
        (other(|s| s.sha256 = None), "modify"),
        (
            other(|s| s.sha256 = Some(Sha256::from_bytes([2; 32]))),
            "modify",
        ),
        (other(|s| s.size = 1), "modify"),
        (other(|s| s.kind = FileKind::Link), "modify"),
        (other(|s| s.mode = FileMode::new(0o4755)), "attributes"),
        (other(|s| s.uid = 1000), "attributes"),
        (other(|s| s.gid = 1000), "attributes"),
        // Both: what it holds matters more.
        (
            other(|s| {
                s.uid = 1000;
                s.size = 1;
            }),
            "modify",
        ),
    ] {
        assert_eq!(change.action(), action, "{change:?}");
        let event = event(change);
        let json = event.to_json().unwrap();
        assert_eq!(Event::from_json(json.as_bytes()).unwrap(), event);
    }
}

#[test]
fn only_the_fields_of_a_change_are_accepted() {
    let created = json_of(&event(Change::Created { after: state(1) }));
    let with = |edit: &dyn Fn(&mut Value)| {
        let mut value = created.clone();
        edit(&mut value);
        value
    };
    let actor = json!({"pid": 1, "ppid": null, "uid": 0, "exe": "/x"});
    assert_refused(
        &with(&|v| v["actor"] = actor.clone()),
        "`actor` is not allowed for category `file_change`",
    );
    assert_refused(
        &with(&|v| v["target"]["user"] = json!("root")),
        "`target.user` is not allowed for category `file_change`",
    );
    let without = |key: &str| {
        with(&|v| {
            v["target"].as_object_mut().unwrap().remove(key);
        })
    };
    assert_refused(&without("path"), "requires `target.path`");
    assert_refused(&without("after"), "requires `target.after`");
    // Every part of a state is written, `null` included.
    let state_without = with(&|v| {
        v["target"]["after"]
            .as_object_mut()
            .unwrap()
            .remove("sha256");
    });
    assert_refused(&state_without, "sha256");
    assert_refused(
        &with(&|v| v["target"]["after"]["inode"] = json!(1)),
        "inode",
    );
    assert_refused(
        &with(&|v| v["schema"] = json!("tw.event/1")),
        "category `file_change` is not part of tw.event/1",
    );
    // A file that something was done to is another category.
    let read = with(&|v| {
        v["category"] = json!("file");
        v["actor"] = actor.clone();
    });
    assert_refused(&read, "`target.after` is not allowed for category `file`");
}

#[test]
fn a_program_with_more_rights_says_which() {
    let plain = event(Change::Created { after: state(1) });
    assert!(json_of(&plain)["target"].get("privilege").is_none());
    for privilege in Privilege::ALL {
        let mut event = plain.clone();
        let Body::FileChange(file) = &mut event.body else {
            panic!("{event:?}");
        };
        file.privilege = Some(privilege);
        let json = json_of(&event);
        assert_eq!(json["target"]["privilege"], json!(privilege.as_str()));
        let read = Event::from_json(json.to_string().as_bytes()).unwrap();
        assert_eq!(read, event);
    }
    let mut odd = json_of(&plain);
    odd["target"]["privilege"] = json!("root");
    assert_refused(&odd, "root");
}

#[test]
fn a_mode_has_one_spelling() {
    assert_eq!(FileMode::new(0o104_755).to_string(), "4755");
    assert_eq!(FileMode::new(0o100_000).to_string(), "0000");
    assert_eq!(FileMode::new(0o1777).bits(), 0o1777);
    let mut value = json_of(&event(Change::Created { after: state(1) }));
    for bad in [
        json!("644"),
        json!("00644"),
        json!("0848"),
        json!("+644"),
        json!(420),
        json!(""),
    ] {
        value["target"]["after"]["mode"] = bad;
        assert_refused(&value, "4 octal digits");
    }
}
