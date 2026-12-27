//! Authentication events (`tw.event/2`): who tried, to what, from where, and whether it worked.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::{Value, json};
use tw_schema::{
    Action, AuthenticationTarget, Body, Category, Event, EventId, FilePath, Hostname, Keyword,
    LogRecord, Outcome, Process, RawText, Remote, Source, Target, Timestamp, UserName,
};

fn sshd() -> Process {
    Process {
        pid: 812,
        ppid: None,
        uid: 0,
        exe: FilePath::new("/usr/sbin/sshd").unwrap(),
    }
}

fn event(body: Body) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::from_unix_nanos(1_796_485_862_481_123_456).unwrap(),
        host: Hostname::new("srv-01").unwrap(),
        source: Source::new("tw-core.auth").unwrap(),
        action: Action::new("login").unwrap(),
        body,
        container: None,
        caused_by: Some(EventId::generate()),
        seals: Vec::new(),
    }
}

fn login_as(user: UserName, source: Option<Remote>) -> Event {
    event(Body::Act {
        actor: sshd(),
        target: Target::Authentication(AuthenticationTarget {
            service: Keyword::new("sshd").unwrap(),
            outcome: Outcome::Failure,
            user,
            method: Some(Keyword::new("keyboard-interactive/pam").unwrap()),
            source,
        }),
    })
}

fn login(user: &[u8], source: Option<Remote>) -> Event {
    login_as(UserName::new(user).unwrap(), source)
}

fn auth_target(event: &Event) -> &AuthenticationTarget {
    match event.target() {
        Some(Target::Authentication(target)) => target,
        other => panic!("expected an authentication target, got {other:?}"),
    }
}

fn json_of(event: &Event) -> Value {
    serde_json::from_str(&event.to_json().unwrap()).unwrap()
}

fn round_trip(event: &Event) -> Event {
    Event::from_json(event.to_json().unwrap().as_bytes()).unwrap()
}

fn assert_refused(value: &Value, expected: &str) {
    match Event::from_json(value.to_string().as_bytes()) {
        Ok(event) => panic!("decoding should fail, got {event:?}"),
        Err(error) => {
            let message = error.to_string();
            assert!(
                message.contains(expected),
                "expected {expected:?} in {message:?}"
            );
        }
    }
}

#[test]
fn an_authentication_event_has_a_flat_target() {
    let source = Remote::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7)),
        Some(51234),
    );
    let event = login(b"root", Some(source));
    assert_eq!(event.category(), Category::Authentication);
    assert_eq!(
        json_of(&event)["target"],
        json!({
            "service": "sshd",
            "outcome": "failure",
            "user": "root",
            "method": "keyboard-interactive/pam",
            "source_ip": "2001:db8::7",
            "source_port": 51234,
        })
    );
    assert_eq!(json_of(&event)["category"], json!("authentication"));
    assert_eq!(round_trip(&event), event);
}

#[test]
fn optional_authentication_fields_are_left_out() {
    let event = event(Body::Act {
        actor: sshd(),
        target: Target::Authentication(AuthenticationTarget {
            service: Keyword::new("sudo").unwrap(),
            outcome: Outcome::Success,
            user: UserName::new("alice").unwrap(),
            method: None,
            source: None,
        }),
    });
    assert_eq!(
        json_of(&event)["target"],
        json!({"service": "sudo", "outcome": "success", "user": "alice"})
    );
    assert_eq!(round_trip(&event), event);
}

#[test]
fn an_authentication_event_needs_an_actor_and_version_2() {
    let mut without_actor = json_of(&login(b"root", None));
    without_actor.as_object_mut().unwrap().remove("actor");
    assert_refused(&without_actor, "category `authentication` requires `actor`");

    let mut v1 = json_of(&login(b"root", None));
    v1["schema"] = json!("tw.event/1");
    v1["actor"]["ppid"] = json!(1);
    assert_refused(&v1, "category `authentication` is not part of tw.event/1");
}

// ------------------------------------------------------------ source address

#[test]
fn an_ipv4_mapped_address_is_turned_into_ipv4_by_the_constructor() {
    // The parser can never build an event that decoding would refuse.
    let mapped = Ipv4Addr::new(203, 0, 113, 7).to_ipv6_mapped();
    let remote = Remote::new(IpAddr::V6(mapped), Some(22));
    assert_eq!(remote.ip(), IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)));
    let event = login(b"root", Some(remote));
    assert_eq!(json_of(&event)["target"]["source_ip"], json!("203.0.113.7"));
    assert_eq!(round_trip(&event), event);
}

#[test]
fn an_ipv4_mapped_address_is_refused_on_input() {
    // One host, one spelling in a stored event.
    let remote = Remote::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), None);
    let mut value = json_of(&login(b"root", Some(remote)));
    value["target"]["source_ip"] = json!("::ffff:203.0.113.7");
    assert_refused(&value, "target.source_ip");
}

#[test]
fn a_port_needs_an_address() {
    let mut value = json_of(&login(b"root", None));
    value["target"]["source_port"] = json!(22);
    assert_refused(
        &value,
        "category `authentication` requires `target.source_ip`",
    );
}

// ------------------------------------------------------------ fields

#[test]
fn fields_of_another_category_are_refused() {
    let mut login_with_path = json_of(&login(b"root", None));
    login_with_path["target"]["path"] = json!("/etc/shadow");
    assert_refused(
        &login_with_path,
        "`target.path` is not allowed for category `authentication`",
    );

    let log = event(Body::Log(LogRecord::new(RawText::new("{}").unwrap())));
    let mut log_with_user = json_of(&log);
    log_with_user["target"]["user"] = json!("root");
    assert_refused(
        &log_with_user,
        "`target.user` is not allowed for category `log`",
    );
}

#[test]
fn service_and_method_are_short_words() {
    assert!(Keyword::new("sshd").is_ok());
    assert!(Keyword::new("gssapi-with-mic").is_ok());
    assert!(Keyword::new("Root Login").is_err());
    assert!(Keyword::new("").is_err());
    assert!(Keyword::new("a".repeat(Keyword::MAX_LEN + 1)).is_err());

    let mut value = json_of(&login(b"root", None));
    value["target"]["service"] = json!("ssh\nd");
    assert_refused(&value, "`keyword` may only contain");
    value["target"]["service"] = json!("sshd");
    value["target"]["outcome"] = json!("maybe");
    assert_refused(&value, "unknown variant `maybe`");
}

// ------------------------------------------------------------ the username

#[test]
fn a_username_that_is_not_utf8_is_kept_byte_for_byte() {
    let user = b"r\xffoot\xc3";
    let event = login(user, None);
    // Written the way journalctl writes such a field: an array of byte values.
    assert_eq!(
        json_of(&event)["target"]["user"],
        json!([114, 255, 111, 111, 116, 195])
    );
    let decoded = round_trip(&event);
    assert_eq!(decoded, event);
    assert_eq!(auth_target(&decoded).user.name().as_bytes(), user);
    assert_eq!(auth_target(&decoded).user.name().as_str(), None);

    let mut value = json_of(&event);
    value["target"]["user"] = json!([114, 111, 111, 116]);
    assert_refused(&value, "valid UTF-8 must be written as a string");
}

#[test]
fn a_long_username_is_cut_at_1_kib_and_keeps_its_length() {
    assert!(UserName::new(vec![b'a'; UserName::MAX_LEN]).is_ok());
    assert!(UserName::new(vec![b'a'; UserName::MAX_LEN + 1]).is_err());

    // Text: cut on a character ("€" is 3 bytes, 1024 is not a multiple of 3).
    let long = "€".repeat(1000);
    let user = UserName::truncating(long.clone());
    assert_eq!(user.original_bytes(), Some(long.len() as u64));
    let kept = user.name().as_str().expect("the name stays text");
    assert_eq!(kept.len(), UserName::MAX_LEN / 3 * 3);
    assert!(long.starts_with(kept));

    let event = login_as(user, None);
    let json = json_of(&event);
    assert_eq!(json["target"]["user_original_bytes"], json!(long.len()));
    assert_eq!(round_trip(&event), event);

    // Not text as a whole: cut on a byte, at exactly the limit.
    let mut raw = long.into_bytes();
    raw.push(0xff);
    let user = UserName::truncating(raw.clone());
    assert_eq!(user.name().as_bytes(), &raw[..UserName::MAX_LEN]);
    assert_eq!(user.original_bytes(), Some(raw.len() as u64));
    let event = login_as(user, None);
    assert_eq!(round_trip(&event), event);

    // A name that fits is not marked as cut.
    assert_eq!(UserName::truncating("root").original_bytes(), None);
}

#[test]
fn username_limits_hold_on_input() {
    let mut value = json_of(&login(b"root", None));
    value["target"]["user"] = json!("a".repeat(UserName::MAX_LEN + 1));
    assert_refused(
        &value,
        "`target.user` is 1025 bytes long, the maximum is 1024",
    );
}

/// A login claiming that `user` is what was kept of a name of `original` bytes.
fn claimed_cut(user: Value, original: usize) -> Value {
    let mut value = json_of(&login(b"root", None));
    value["target"]["user"] = user;
    value["target"]["user_original_bytes"] = json!(original);
    value
}

#[test]
fn a_cut_username_must_be_what_the_cut_leaves() {
    const MAX: usize = UserName::MAX_LEN;
    let refused = "user truncation metadata is inconsistent";
    let text = |len: usize| json!("a".repeat(len));
    let not_utf8 = |len: usize| json!(vec![0xffu8; len]);

    // Nothing was cut, or a cut is claimed below the 1 KiB limit.
    assert_refused(&claimed_cut(json!("root"), 4), refused);
    assert_refused(&claimed_cut(json!("root"), 5000), refused);
    assert_refused(&claimed_cut(text(MAX - 1), MAX), refused);
    // Past the limit, exactly the limit is kept, or up to 3 bytes less for text.
    assert_refused(&claimed_cut(text(MAX - 4), MAX + 100), refused);
    assert_refused(&claimed_cut(not_utf8(MAX - 1), MAX + 100), refused);

    for kept in [text(MAX), text(MAX - 3), not_utf8(MAX)] {
        let value = claimed_cut(kept, MAX + 100);
        let decoded = Event::from_json(value.to_string().as_bytes()).unwrap();
        assert_eq!(
            auth_target(&decoded).user.original_bytes(),
            Some(MAX as u64 + 100)
        );
        assert_eq!(round_trip(&decoded), decoded);
    }
}
