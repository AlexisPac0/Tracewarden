//! How a program started: what `tw.event/2` says of it, and what it refuses.

#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use serde_json::{Value, json};
use tw_schema::{Body, Event, Remote, Start, Target, Work};

fn event(more: &Value) -> Value {
    let mut target = json!({ "exe": "/usr/bin/bash", "argv": ["sh"] });
    for (key, value) in more.as_object().unwrap() {
        target[key] = value.clone();
    }
    json!({
        "schema": "tw.event/2", "id": "01JF7Q2X9M4K8T3V5B6N0P1R2S", "time": "2026-12-05T15:51:02Z", "host": "pc",
        "source": "ebpf.exec", "category": "process", "action": "exec",
        "actor": { "pid": 2, "ppid": 1, "uid": 1000, "exe": "/tmp/x" },
        "target": target, "container": null, "caused_by": null,
    })
}

fn read(event: &Value) -> Result<Start, String> {
    let event =
        Event::from_json(event.to_string().as_bytes()).map_err(|error| error.to_string())?;
    match event.body {
        Body::Act {
            target: Target::Process(target),
            ..
        } => Ok(target.start),
        other => panic!("not a program: {other:?}"),
    }
}

#[test]
fn everything_known_of_a_start_is_beside_the_program_and_comes_back() {
    let more = json!({
        "uid": 0, "script": "/tmp/x.sh", "fileless": true, "gained_root": true, "remote_ip": "203.0.113.7",
        "remote_port": 4444,
    });
    let start = read(&event(&more)).unwrap();
    assert_eq!(start.uid, Some(0));
    assert_eq!(start.script.as_ref().unwrap().as_str(), "/tmp/x.sh");
    assert!(start.fileless && start.gained_root && !start.own_network);
    assert_eq!(
        start.remote,
        Some(Remote::new("203.0.113.7".parse().unwrap(), Some(4444)))
    );

    let again = Event::from_json(event(&more).to_string().as_bytes()).unwrap();
    let again: Value = serde_json::from_str(&again.to_json().unwrap()).unwrap();
    assert_eq!(again["target"], event(&more)["target"]);
}

#[test]
fn a_network_of_its_own_is_said_since_version_3() {
    let mut event = event(&json!({ "own_network": true }));
    let refused = read(&event).unwrap_err();
    assert!(refused.contains("target.own_network"), "{refused}");
    event["schema"] = json!("tw.event/3");
    assert!(read(&event).unwrap().own_network);
    let again = Event::from_json(event.to_string().as_bytes()).unwrap();
    let again: Value = serde_json::from_str(&again.to_json().unwrap()).unwrap();
    assert_eq!(again["target"], event["target"]);
}

#[test]
fn what_is_not_known_is_left_out() {
    assert_eq!(read(&event(&json!({}))).unwrap(), Start::default());
    let plain = Event::from_json(event(&json!({})).to_string().as_bytes()).unwrap();
    let plain: Value = serde_json::from_str(&plain.to_json().unwrap()).unwrap();
    assert_eq!(
        plain["target"],
        json!({ "exe": "/usr/bin/bash", "argv": ["sh"] })
    );
}

#[test]
fn what_makes_no_sense_is_refused() {
    for (more, expected) in [
        (json!({ "fileless": false }), "target.fileless"),
        (json!({ "gained_root": false }), "target.gained_root"),
        (json!({ "own_network": false }), "target.own_network"),
        (json!({ "remote_port": 1 }), "target.remote_ip"),
        (
            json!({ "remote_ip": "::ffff:203.0.113.7" }),
            "target.remote_ip",
        ),
        (json!({ "path": "/x" }), "target.path"),
    ] {
        let error = read(&event(&more)).unwrap_err();
        assert!(error.contains(expected), "{more}: {error}");
    }
    let mut old = event(&json!({ "uid": 0 }));
    old["schema"] = json!("tw.event/1");
    assert!(read(&old).unwrap_err().contains("tw.event/1"));

    let mut port = event(&json!({}));
    port["category"] = json!("port");
    port["target"] =
        json!({ "protocol": "tcp", "address": "::", "port_number": 1, "gained_root": true });
    assert!(read(&port).unwrap_err().contains("target.gained_root"));
}

#[test]
fn what_it_does_with_the_processor_came_with_tw_event_4() {
    for work in Work::ALL {
        let mut whole = event(&json!({ "work": work.as_str() }));
        assert!(Event::from_json(whole.to_string().as_bytes()).is_err());
        whole["schema"] = json!("tw.event/4");
        let read = Event::from_json(whole.to_string().as_bytes()).unwrap();
        let Body::Act {
            target: Target::Process(process),
            ..
        } = &read.body
        else {
            panic!("{read:?}");
        };
        assert_eq!(process.start.work, Some(work));
        let again: Value = serde_json::from_str(&read.to_json().unwrap()).unwrap();
        whole["schema"] = json!("tw.event/6");
        assert_eq!(again, whole);
    }
    let mut unknown = event(&json!({ "work": "sleeping" }));
    unknown["schema"] = json!("tw.event/4");
    assert!(Event::from_json(unknown.to_string().as_bytes()).is_err());
}

#[test]
fn what_gave_a_program_to_an_interpreter_came_with_tw_event_4() {
    let mut whole = event(&json!({ "input": "curl -fsSL https://example.com/install.sh" }));
    let refused = read(&whole).unwrap_err().to_string();
    assert!(refused.contains("target.input"), "{refused}");
    whole["schema"] = json!("tw.event/4");
    let input = read(&whole).unwrap().input.unwrap();
    assert_eq!(
        input.text().as_str(),
        Some("curl -fsSL https://example.com/install.sh")
    );
    let mut cut = event(&json!({ "input": "x".repeat(1024), "input_original_bytes": 3000 }));
    cut["schema"] = json!("tw.event/4");
    assert_eq!(
        read(&cut).unwrap().input.unwrap().original_bytes(),
        Some(3000)
    );
    let mut alone = event(&json!({ "input_original_bytes": 3000 }));
    alone["schema"] = json!("tw.event/4");
    assert!(read(&alone).is_err());
}

#[test]
fn the_number_of_what_another_process_started_came_with_tw_event_4() {
    let mut whole = event(&json!({ "pid": 4242 }));
    let refused = read(&whole).unwrap_err();
    assert!(refused.contains("target.pid"), "{refused}");
    whole["schema"] = json!("tw.event/4");
    assert_eq!(read(&whole).unwrap().pid, Some(4242));
    let again = Event::from_json(whole.to_string().as_bytes()).unwrap();
    let again: Value = serde_json::from_str(&again.to_json().unwrap()).unwrap();
    assert_eq!(again["target"], whole["target"]);
    whole["target"]["pid"] = json!(0);
    assert!(read(&whole).unwrap_err().contains("target.pid"));
}

#[test]
fn where_a_program_was_downloaded_from_came_with_tw_event_5() {
    let address = "https://github.com/x/y/releases/download/v1/y.exe";
    let mut whole = event(&json!({ "downloaded_from": address, "signed_by": "Example, Inc." }));
    whole["schema"] = json!("tw.event/4");
    let refused = read(&whole).unwrap_err();
    assert!(refused.contains("target.downloaded_from"), "{refused}");
    whole["schema"] = json!("tw.event/5");
    let start = read(&whole).unwrap();
    assert_eq!(start.downloaded_from.unwrap().as_str(), Some(address));
    assert_eq!(start.signed_by.unwrap().as_str(), Some("Example, Inc."));
    let again = Event::from_json(whole.to_string().as_bytes()).unwrap();
    let again: Value = serde_json::from_str(&again.to_json().unwrap()).unwrap();
    assert_eq!(again["target"], whole["target"]);
    for odd in [
        json!({ "signed_by": "Example, Inc." }),
        json!({ "downloaded_from": "" }),
        json!({ "downloaded_from": "x".repeat(513) }),
    ] {
        let mut odd = event(&odd);
        odd["schema"] = json!("tw.event/5");
        assert!(read(&odd).is_err(), "{odd}");
    }
}

#[test]
fn an_event_on_a_file_says_for_which_assistant_it_was_opened_since_the_sixth_version() {
    let text = |version: u8| {
        format!(
            r#"{{"schema":"tw.event/{version}","id":"01JF7Q2X9M4K8T3V5B6N0P1R2S","time":"2027-01-02T00:51:02Z","host":"pc","source":"test",
            "category":"file","action":"open","actor":{{"pid":2,"ppid":1,"uid":1000,"exe":"/usr/bin/cat"}},
            "target":{{"path":"/home/al/.ssh/id_rsa","secret":"ssh_key","assistant":"Claude Code"}},"container":null,"caused_by":null}}"#
        )
    };
    let event = Event::from_json(text(6).as_bytes()).unwrap();
    let Some(Target::File(file)) = event.target() else {
        panic!("{event:?}");
    };
    let name = file.assistant.as_ref().map(|name| name.as_str());
    assert_eq!(name, Some("Claude Code"));
    assert_eq!(
        Event::from_json(event.to_json().unwrap().as_bytes()).unwrap(),
        event
    );
    let error = Event::from_json(text(5).as_bytes())
        .unwrap_err()
        .to_string();
    assert!(error.contains("target.assistant"), "{error}");
}
