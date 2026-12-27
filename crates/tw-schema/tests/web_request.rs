//! `web_request` events: what a web server wrote about a request.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use serde_json::{Value, json};
use tw_schema::{
    Action, Body, Category, Event, EventId, FilePath, Hostname, LogRecord, Remote, RequestUri,
    Sign, Source, Timestamp, UserAgent, Verb, WebRequest,
};

fn event_of(body: Body) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("srv-01").unwrap(),
        source: Source::new("tw-core.web").unwrap(),
        action: Action::new("request").unwrap(),
        body,
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

fn request() -> WebRequest {
    WebRequest {
        log: FilePath::new("/var/log/nginx/access.log").unwrap(),
        source: Remote::new("::ffff:203.0.113.7".parse().unwrap(), None),
        verb: Some(Verb::new("GET").unwrap()),
        uri: RequestUri::truncating("/.env"),
        status: 404,
        user_agent: Some(UserAgent::truncating("curl/8")),
        sign: Some(Sign::SecretFile),
        size: Some(153),
        is_fallback: false,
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
fn a_request_names_no_process() {
    let event = event_of(Body::WebRequest(request()));
    assert_eq!(event.category(), Category::WebRequest);
    assert_eq!((event.actor(), event.target()), (None, None));
    let json = json_of(&event);
    assert_eq!(json["category"], json!("web_request"));
    assert!(json.get("actor").is_none());
    assert_eq!(
        json["target"],
        json!({
            "log": "/var/log/nginx/access.log", "source_ip": "203.0.113.7", "verb": "GET",
            "uri": "/.env", "status": 404, "user_agent": "curl/8", "sign": "secret_file",
            "size": 153,
        })
    );
    assert_eq!(
        Event::from_json(json.to_string().as_bytes()).unwrap(),
        event
    );
}

#[test]
fn what_is_not_known_is_left_out_and_what_is_long_is_cut() {
    let mut request = request();
    request.verb = None;
    request.user_agent = None;
    request.sign = None;
    request.size = None;
    request.uri = RequestUri::truncating([0x16, 0x03, 0xff].repeat(1000));
    let event = event_of(Body::WebRequest(request));
    let json = json_of(&event);
    let target = json["target"].as_object().unwrap();
    let keys: Vec<&str> = target.keys().map(String::as_str).collect();
    let mut expected = ["log", "source_ip", "status", "uri", "uri_original_bytes"];
    expected.sort_unstable();
    let mut found = keys.clone();
    found.sort_unstable();
    assert_eq!(found, expected);
    assert_eq!(target["uri"].as_array().unwrap().len(), 2048);
    assert_eq!(target["uri_original_bytes"], json!(3000));
    assert_eq!(
        Event::from_json(json.to_string().as_bytes()).unwrap(),
        event
    );
}

#[test]
fn a_fallback_page_is_said_and_only_then() {
    let mut request = request();
    request.is_fallback = true;
    let event = event_of(Body::WebRequest(request));
    let mut json = json_of(&event);
    assert_eq!(json["target"]["fallback"], json!(true));
    assert_eq!(
        Event::from_json(json.to_string().as_bytes()).unwrap(),
        event
    );
    json["target"]["fallback"] = json!(false);
    assert_refused(&json, "it is left out when it is not so");
}

#[test]
fn every_sign_is_written_as_it_is_named() {
    for sign in Sign::ALL {
        let mut request = request();
        request.sign = Some(sign);
        let json = json_of(&event_of(Body::WebRequest(request)));
        assert_eq!(json["target"]["sign"], json!(sign.as_str()));
    }
}

#[test]
fn only_the_fields_of_a_request_are_accepted() {
    let good = json_of(&event_of(Body::WebRequest(request())));
    let with = |edit: &dyn Fn(&mut Value)| {
        let mut value = good.clone();
        edit(&mut value);
        value
    };
    let target = |key: &str, value: Value| with(&|v| v["target"][key] = value.clone());
    let actor = json!({"pid": 1, "ppid": null, "uid": 0, "exe": "/x"});
    for (value, expected) in [
        (
            with(&|v| v["actor"] = actor.clone()),
            "`actor` is not allowed for category `web_request`",
        ),
        (
            with(&|v| v["schema"] = json!("tw.event/1")),
            "is not part of tw.event/1",
        ),
        (
            target("source_port", json!(1)),
            "`target.source_port` is not allowed",
        ),
        (target("status", json!(1000)), "at most three digits"),
        (
            target("source_ip", json!("::ffff:1.2.3.4")),
            "must be written as IPv4",
        ),
        (target("verb", json!("get")), "uppercase ASCII letters"),
        (target("sign", json!("sqli")), "sqli"),
        (
            target("uri", json!("a".repeat(2049))),
            "the maximum is 2048",
        ),
        (
            target("uri_original_bytes", json!(9000)),
            "truncation metadata is inconsistent",
        ),
        (
            target("user_agent_original_bytes", json!(9000)),
            "truncation metadata is inconsistent",
        ),
    ] {
        assert_refused(&value, expected);
    }
    for key in ["log", "source_ip", "uri", "status"] {
        let without = with(&|v| {
            v["target"].as_object_mut().unwrap().remove(key);
        });
        assert_refused(&without, &format!("requires `target.{key}`"));
    }
    let length_alone = with(&|v| {
        let target = v["target"].as_object_mut().unwrap();
        target.remove("user_agent");
        target.insert("user_agent_original_bytes".to_owned(), json!(9000));
    });
    assert_refused(&length_alone, "requires `target.user_agent`");
}

#[test]
fn a_log_record_may_say_which_file_it_is_from() {
    let log = FilePath::new("/var/log/nginx/access.log").unwrap();
    let mut record = vec![b'a'; 70_000];
    record.push(b'\n');
    for record in [
        LogRecord::truncating("a line\n"),
        LogRecord::truncating(record),
    ] {
        assert_eq!(record.log(), None);
        let event = event_of(Body::Log(record.read_from(log.clone())));
        let json = json_of(&event);
        assert_eq!(json["target"]["log"], json!("/var/log/nginx/access.log"));
        assert_eq!(
            Event::from_json(json.to_string().as_bytes()).unwrap(),
            event
        );
    }
}
