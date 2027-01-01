//! Packages of npm and of Python, in `tw.event/6` (ADR 0070).

#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use tw_schema::{Event, PackageTarget, Target, Trap};

fn text(version: u8, name: &str) -> String {
    format!(
        r#"{{"schema":"tw.event/{version}","id":"01JF7Q2X9M4K8T3V5B6N0P1R2S","time":"2027-01-02T00:51:02Z","host":"pc","source":"tw-core.packages",
        "category":"package","action":"install","actor":{{"pid":2,"ppid":1,"uid":1000,"exe":"/usr/bin/node"}},
        "target":{{"name":"{name}","path":"/home/al/app/node_modules/chalk","trap":"known_malicious","file":"/home/al/app/node_modules/chalk/package.json"}},
        "container":null,"caused_by":null}}"#
    )
}

#[test]
fn a_package_keeps_what_was_said_of_it() {
    let event = Event::from_json(text(6, "chalk@5.6.1").as_bytes()).unwrap();
    let Some(Target::Package(package)) = event.target() else {
        panic!("{event:?}");
    };
    assert_eq!(
        (package.name.as_bytes(), package.trap),
        (&b"chalk@5.6.1"[..], Trap::KnownMalicious)
    );
    let again = Event::from_json(event.to_json().unwrap().as_bytes()).unwrap();
    assert_eq!(again, event);
}

#[test]
fn what_is_no_package_is_refused() {
    let refused = |text: String, expected: &str| {
        let error = Event::from_json(text.as_bytes()).unwrap_err().to_string();
        assert!(error.contains(expected), "{error}");
    };
    refused(text(5, "x@1"), "tw.event/5");
    refused(text(6, ""), "target.name");
    refused(
        text(6, &"x".repeat(PackageTarget::LONGEST + 1)),
        "target.name",
    );
    refused(
        text(6, "x@1").replace("\"trap\":\"known_malicious\",", ""),
        "target.trap",
    );
}
