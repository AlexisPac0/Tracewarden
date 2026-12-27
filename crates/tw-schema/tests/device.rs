//! `device` events: what was plugged in, and what is refused in one.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use serde_json::{Value, json};
use tw_schema::{
    Action, Body, Category, Device, DeviceId, DeviceKind, Event, EventId, Hostname, Keyword,
    RawText, Source, Timestamp,
};

fn event_of(device: Device) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("pc").unwrap(),
        source: Source::new("sensor.device").unwrap(),
        action: Action::new("plugged").unwrap(),
        body: Body::Device(device),
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

fn device() -> Device {
    Device {
        port: Keyword::new("1-2.4").unwrap(),
        vendor_id: DeviceId::new(0x046d),
        product_id: DeviceId::new(0x000a),
        vendor: Some(RawText::new("Logitech").unwrap()),
        product: Some(RawText::new([b'K', 0xff]).unwrap()),
        serial: None,
        kinds: [DeviceKind::Storage, DeviceKind::Keyboard]
            .into_iter()
            .collect(),
        is_new: true,
    }
}

fn json_of(event: &Event) -> Value {
    serde_json::from_str(&event.to_json().unwrap()).unwrap()
}

#[test]
fn a_device_names_nobody_and_keeps_the_bytes_it_said() {
    let event = event_of(device());
    assert_eq!(event.category(), Category::Device);
    assert_eq!((event.actor(), event.target()), (None, None));
    let json = json_of(&event);
    assert_eq!(json["category"], json!("device"));
    assert!(json.get("actor").is_none());
    assert_eq!(
        json["target"],
        json!({
            "port": "1-2.4", "vendor_id": "046d", "product_id": "000a", "vendor": "Logitech",
            "product": [75, 255], "is": { "keyboard": true, "storage": true }, "new": true,
        })
    );
    assert_eq!(
        Event::from_json(json.to_string().as_bytes()).unwrap(),
        event
    );
}

#[test]
fn a_device_of_no_known_kind_says_so() {
    let event = event_of(Device {
        kinds: [].into_iter().collect(),
        is_new: false,
        ..device()
    });
    let json = json_of(&event);
    assert_eq!(json["target"]["is"], json!({}));
    assert!(json["target"].get("new").is_none());
    assert_eq!(
        Event::from_json(json.to_string().as_bytes()).unwrap(),
        event
    );
}

#[test]
fn what_no_device_can_be_is_refused() {
    let refused = |path: &str, value: Value, expected: &str| {
        let mut json = json_of(&event_of(device()));
        json["target"][path] = value;
        let error = Event::from_json(json.to_string().as_bytes()).unwrap_err();
        assert!(error.to_string().contains(expected), "{path}: {error}");
    };
    let digits = "four lowercase hexadecimal digits";
    refused("vendor_id", json!("046D"), digits);
    refused("vendor_id", json!("46d"), digits);
    refused("product_id", json!("+46d"), digits);
    refused("new", json!(false), "it is left out when it is not so");
    refused("is", json!({ "keyboard": false }), "is `true`");
    refused("is", json!({ "printer": true }), "printer");
    refused("serial", json!("x".repeat(513)), "512");
    refused("path", json!("/dev/sda"), "target.path");
    for field in ["port", "vendor_id", "product_id", "is"] {
        let mut json = json_of(&event_of(device()));
        json["target"].as_object_mut().unwrap().remove(field);
        let error = Event::from_json(json.to_string().as_bytes()).unwrap_err();
        assert!(error.to_string().contains(field), "{field}: {error}");
    }
    // The same kind said twice.
    let text = event_of(device()).to_json().unwrap();
    let twice = text.replace("\"keyboard\":true", "\"keyboard\":true,\"keyboard\":true");
    assert_ne!(text, twice);
    assert!(Event::from_json(twice.as_bytes()).is_err());
}

#[test]
fn a_device_has_no_actor() {
    let mut json = json_of(&event_of(device()));
    json["actor"] = json!({ "pid": 1, "uid": 0, "exe": "/bin/sh" });
    assert!(Event::from_json(json.to_string().as_bytes()).is_err());
}
