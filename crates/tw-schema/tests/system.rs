//! `system` events: what happened to the system itself, and what is refused in one.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use serde_json::{Value, json};
use tw_schema::{
    Action, Body, Category, CommandLine, Event, EventId, FilePath, Hostname, Source, SystemChange,
    SystemName, Timestamp, Trace, UserName,
};

fn event_of(change: SystemChange) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("pc").unwrap(),
        source: Source::new("tw-core.windows").unwrap(),
        action: Action::new("system").unwrap(),
        body: Body::System(change),
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

fn change() -> SystemChange {
    SystemChange {
        what: Trace::ServiceInstalled,
        name: Some(SystemName::truncating("Updater")),
        exe: Some(FilePath::new(r"C:\Users\Public\x.exe").unwrap()),
        pid: Some(4242),
        command: Some(CommandLine::truncating(r"C:\Users\Public\x.exe -q")),
        user: Some(UserName::truncating("al")),
        is_suspicious: true,
    }
}

fn json_of(event: &Event) -> Value {
    serde_json::from_str(&event.to_json().unwrap()).unwrap()
}

#[test]
fn it_is_written_with_what_is_known_and_read_back() {
    let event = event_of(change());
    assert_eq!(event.category(), Category::System);
    assert_eq!((event.actor(), event.target()), (None, None));
    let json = json_of(&event);
    assert_eq!(json["category"], json!("system"));
    assert_eq!(
        json["target"],
        json!({
            "what": "service_installed", "name": "Updater", "exe": r"C:\Users\Public\x.exe", "pid": 4242,
            "command": r"C:\Users\Public\x.exe -q", "user": "al", "suspicious": true,
        })
    );
    let read = |json: &Value| Event::from_json(json.to_string().as_bytes()).unwrap();
    assert_eq!(read(&json), event);

    let little = event_of(SystemChange {
        what: Trace::LogCleared,
        name: None,
        exe: None,
        pid: None,
        command: None,
        user: None,
        is_suspicious: false,
    });
    let json = json_of(&little);
    assert_eq!(json["target"], json!({ "what": "log_cleared" }));
    assert_eq!(read(&json), little);
}

#[test]
fn a_long_command_is_cut_and_says_so() {
    let long = SystemChange {
        command: Some(CommandLine::truncating("x".repeat(5000))),
        ..change()
    };
    let event = event_of(long);
    let json = json_of(&event);
    assert_eq!(json["target"]["command_original_bytes"], json!(5000));
    assert_eq!(
        Event::from_json(json.to_string().as_bytes()).unwrap(),
        event
    );
}

#[test]
fn each_trace_has_the_name_it_is_written_with() {
    for trace in Trace::ALL {
        assert_eq!(serde_json::to_value(trace).unwrap(), json!(trace.as_str()));
    }
}

#[test]
fn what_no_change_can_be_is_refused() {
    let refused = |change_it: fn(&mut Value), expected: &str| {
        let mut json = json_of(&event_of(change()));
        change_it(&mut json);
        let error = Event::from_json(json.to_string().as_bytes()).unwrap_err();
        assert!(error.to_string().contains(expected), "{error}");
    };
    refused(|json| json["target"]["what"] = json!("magic"), "magic");
    refused(
        |json| {
            json["target"].as_object_mut().unwrap().remove("what");
        },
        "target.what",
    );
    refused(
        |json| json["target"]["suspicious"] = json!(false),
        "left out when it is not so",
    );
    refused(|json| json["target"]["path"] = json!("/x"), "target.path");
    refused(|json| json["target"]["pid"] = json!(0), "target.pid");
    refused(
        |json| json["target"]["name"] = json!("x".repeat(513)),
        "512",
    );
    refused(
        |json| json["actor"] = json!({ "pid": 1, "ppid": null, "uid": 0, "exe": "/x" }),
        "actor",
    );
}

#[test]
fn what_people_paste_and_what_diverts_the_web_came_with_tw_event_4() {
    for trace in Trace::ALL {
        let mut json = json_of(&event_of(SystemChange {
            what: trace,
            pid: None,
            ..change()
        }));
        assert!(Event::from_json(json.to_string().as_bytes()).is_ok());
        json["schema"] = json!("tw.event/3");
        let is_new = matches!(
            trace,
            Trace::PastedCommand
                | Trace::FetchedAndRun
                | Trace::CertificateTrusted
                | Trace::ProxySet
                | Trace::SiteDiverted
                | Trace::DnsSet
        );
        let read = Event::from_json(json.to_string().as_bytes());
        assert_eq!(read.is_err(), is_new, "{trace:?}");
    }
}

#[test]
fn the_process_that_did_it_came_with_tw_event_4() {
    let mut json = json_of(&event_of(change()));
    json["schema"] = json!("tw.event/3");
    let error = Event::from_json(json.to_string().as_bytes()).unwrap_err();
    assert!(error.to_string().contains("target.pid"), "{error}");
    json["target"].as_object_mut().unwrap().remove("pid");
    assert!(Event::from_json(json.to_string().as_bytes()).is_ok());
}
