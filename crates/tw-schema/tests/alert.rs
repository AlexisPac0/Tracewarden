//! The alert formats `tw.alert/1` (ADR 0013) to `tw.alert/3` (ADR 0061): every body round-trips, decoding is strict, every
//! limit is checked both ways, and the largest alert fits in `MAX_ALERT_JSON_BYTES`.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::net::{IpAddr, Ipv6Addr};

use proptest::prelude::*;
use serde_json::{Value as Json, json};
use tw_schema::act::Role;
use tw_schema::alert::{
    ALERT_SCHEMAS, Alert, AlertsNotWritten, Ban, Body, Collected, CollectedValue, Detection,
    EventsDropped, FeatureId, HeldField, HeldKey, JournalRestarted, KeyField, MAX_ALERT_JSON_BYTES,
    MAX_COLLECTED_FIELDS, MAX_COLLECTED_TEXT_BYTES, MAX_COLLECTED_VALUES, MAX_EVENTS,
    MAX_FILE_BYTES, MAX_HELD_KEYS, MAX_HELD_TEXT_BYTES, MAX_KEY_FIELDS, MAX_KEY_TEXT_BYTES,
    MAX_REASON_BYTES, MAX_REFUSED, MAX_TITLE_BYTES, NetworkChange, Pause, Refused, RuleRef,
    RulesRefused, SELF_FEATURES, Severity, Sha256, StateFull, Suppressed, Suppression, Value,
};
use tw_schema::{EventId, FilePath, Hostname, RawText, Timestamp, ToolName};

const HASH: &str = "9f2c4e6a8b0d1f3e5a7c9e1b3d5f7a9c0e2b4d6f8a1c3e5b7d9f0a2c4e6b8d0f";

fn at(seconds: i128) -> Timestamp {
    Timestamp::from_unix_nanos(1_797_000_000_000_000_000 + seconds * 1_000_000_000).unwrap()
}

fn id(n: u128) -> EventId {
    EventId::from_u128((1 << 120) + n)
}

fn text(value: &str) -> Value {
    Value::Text(RawText::new(value).unwrap())
}

fn rule_ref() -> RuleRef {
    RuleRef {
        file: RawText::new("identity/TW-IDN-001.toml").unwrap(),
        sha256: HASH.parse().unwrap(),
        severity: None,
    }
}

fn detection() -> Detection {
    Detection {
        key: vec![KeyField {
            field: "target.source_ip".to_owned(),
            value: Value::Ip("203.0.113.7".parse().unwrap()),
        }],
        first: at(1),
        last: at(3),
        count: 5,
        repeat: false,
        events: (1..=5).map(id).collect(),
        trigger: id(5),
        collected: vec![Collected {
            field: "target.user".to_owned(),
            values: vec![CollectedValue {
                value: text("root"),
                cut: false,
            }],
            others: 0,
        }],
    }
}

/// An alert of `feature` with `body`, from a rule when `rule` is set.
fn alert(feature: &str, rule: bool, body: Body) -> Alert {
    Alert {
        id: id(100),
        time: at(4),
        host: Hostname::new("srv-01").unwrap(),
        feature: FeatureId::new(feature).unwrap(),
        severity: Severity::High,
        title: "Five failed logins from one source in two minutes".to_owned(),
        rule: rule.then(rule_ref),
        suppressed: None,
        body,
    }
}

fn brute_force() -> Alert {
    alert("TW-IDN-001", true, Body::Detection(detection()))
}

/// The JSON of `alert`, as a value to edit.
fn json_of(alert: &Alert) -> Json {
    serde_json::from_str(&alert.to_json().unwrap()).unwrap()
}

/// Decodes `value`, which must be refused with a message holding every part of `expected`.
fn refused(value: &Json, expected: &[&str]) {
    let message = match Alert::from_json(value.to_string().as_bytes()) {
        Ok(_) => panic!("accepted: {value}"),
        Err(error) => error.to_string(),
    };
    for part in expected {
        assert!(message.contains(part), "`{part}` not in: {message}");
    }
}

/// `alert` must be refused when encoded, with `expected` in the message.
fn invalid(alert: &Alert, expected: &str) {
    let message = alert.to_json().unwrap_err().to_string();
    assert!(message.contains(expected), "`{expected}` not in: {message}");
}

/// The alert `build(len)` makes must be accepted at lengths 1 and `max`, and refused, naming
/// `field`, at 0 and `max + 1`.
fn text_limits(field: &str, max: usize, build: impl Fn(usize) -> Alert) {
    for len in [1, max] {
        let alert = build(len);
        let json = alert.to_json().unwrap();
        assert_eq!(Alert::from_json(json.as_bytes()).unwrap(), alert);
    }
    for len in [0, max + 1] {
        invalid(&build(len), field);
    }
}

fn held_key(count: u64) -> HeldKey {
    HeldKey {
        key: vec![HeldField {
            field: "target.user".to_owned(),
            value: Value::Text(RawText::new(&b"\xffroot"[..]).unwrap()),
            cut: false,
        }],
        count,
    }
}

fn suppressing(count: u64, keys: Vec<HeldKey>) -> Alert {
    let suppression = Suppression {
        count,
        first: at(0),
        last: at(59),
        keys,
    };
    alert("TW-IDN-001", true, Body::Suppression(suppression))
}

fn every_body() -> Vec<Alert> {
    let mut suppressed = brute_force();
    suppressed.suppressed = Some(Suppressed {
        count: 312,
        since: at(-60),
    });
    vec![
        brute_force(),
        suppressed,
        alert(
            "TW-IDN-001",
            true,
            Body::Suppression(Suppression {
                count: 4512,
                first: at(0),
                last: at(59),
                keys: vec![held_key(12), held_key(4500)],
            }),
        ),
        alert(
            "TW-SELF-008",
            false,
            Body::StateFull(StateFull {
                rule: FeatureId::new("TW-IDN-001").unwrap(),
                rule_sha256: HASH.parse().unwrap(),
                dropped: 7,
                evicted_total: 9,
            }),
        ),
        alert(
            "TW-SELF-008",
            false,
            Body::EventsDropped(EventsDropped {
                dropped: 1000,
                dropped_total: 3000,
            }),
        ),
        alert(
            "TW-SELF-009",
            false,
            Body::RulesRefused(RulesRefused {
                loaded: 2,
                refused: vec![Refused {
                    file: RawText::new(&b"identity/\xffbad.toml"[..]).unwrap(),
                    reason: "group-writable".to_owned(),
                }],
                more: 0,
            }),
        ),
        alert(
            "TW-SELF-010",
            false,
            Body::AlertsNotWritten(AlertsNotWritten {
                lost: 3,
                lost_total: 5,
            }),
        ),
        alert(
            "TW-SELF-006",
            false,
            Body::JournalRestarted(JournalRestarted {
                quarantine: "quarantine/20261218T100000Z".to_owned(),
                last_seq: Some(41),
                last_hash: Some(HASH.parse().unwrap()),
                reason: "record 42 was modified".to_owned(),
            }),
        ),
        ban(Value::Ipv6Network("2001:db8:0:1::".parse().unwrap())),
        pause("TW-FIL-007"),
        theft(),
        remote_control(),
        named(),
        network(),
    ]
}

fn pause(by: &str) -> Alert {
    let pause = Pause {
        pid: 4242,
        uid: 1000,
        exe: FilePath::new("/tmp/x").unwrap(),
        role: Role::Writer,
        by: FeatureId::new(by).unwrap(),
        simulated: true,
        ended: false,
        closed: 0,
        shut_out: false,
        tool: None,
        alert: None,
        others: 0,
    };
    alert("TW-RSP-005", false, Body::Pause(pause))
}

fn theft() -> Alert {
    let pause = Pause {
        pid: 4242,
        uid: 1000,
        exe: FilePath::new("/tmp/x").unwrap(),
        role: Role::Sender,
        by: FeatureId::new("TW-NET-024").unwrap(),
        simulated: false,
        ended: false,
        closed: 2,
        shut_out: false,
        tool: None,
        alert: None,
        others: 0,
    };
    alert("TW-RSP-007", false, Body::Pause(pause))
}

fn remote_control() -> Alert {
    let pause = Pause {
        pid: 4242,
        uid: 0,
        exe: FilePath::new(r"C:\Program Files\AnyDesk\AnyDesk.exe").unwrap(),
        role: Role::Controller,
        by: FeatureId::new("TW-NET-026").unwrap(),
        simulated: false,
        ended: false,
        closed: 0,
        shut_out: true,
        tool: Some(ToolName::new("AnyDesk").unwrap()),
        alert: None,
        others: 0,
    };
    alert("TW-RSP-009", false, Body::Pause(pause))
}

fn named() -> Alert {
    let pause = Pause {
        pid: 4242,
        uid: 1000,
        exe: FilePath::new("/tmp/x").unwrap(),
        role: Role::Named,
        by: FeatureId::new("TW-EXE-013").unwrap(),
        simulated: false,
        ended: false,
        closed: 1,
        shut_out: false,
        tool: None,
        alert: Some(812),
        others: 2,
    };
    alert("TW-RSP-010", false, Body::Pause(pause))
}

fn network() -> Alert {
    let change = NetworkChange {
        cut: true,
        uid: Some(1000),
    };
    alert("TW-RSP-008", false, Body::Network(change))
}

#[test]
fn what_is_new_is_only_in_the_new_format() {
    let theft = json_of(&theft());
    assert_eq!(theft["schema"], "tw.alert/2");
    assert_eq!(
        theft["pause"],
        json!({"pid": 4242, "uid": 1000, "exe": "/tmp/x", "role": "sender", "by": "TW-NET-024", "simulated": false, "closed": 2})
    );
    let control = json_of(&remote_control());
    assert_eq!(control["schema"], "tw.alert/2");
    assert_eq!(control["pause"]["tool"], "AnyDesk");
    assert_eq!(control["pause"]["role"], "controller");
    let network = json_of(&network());
    assert_eq!(network["schema"], "tw.alert/2");
    assert_eq!(network["network"], json!({"cut": true, "uid": 1000}));
    for mut value in [theft.clone(), network] {
        value["schema"] = json!("tw.alert/1");
        refused(&value, &["tw.alert/2", "tw.alert/1"]);
    }
    let mut old = json_of(&pause("TW-FIL-007"));
    old["schema"] = json!("tw.alert/2");
    refused(&old, &["tw.alert/1", "tw.alert/2"]);
    let named = json_of(&named());
    assert_eq!(named["schema"], "tw.alert/3");
    assert_eq!(
        (&named["pause"]["alert"], &named["pause"]["others"]),
        (&json!(812), &json!(2))
    );
    let mut of_nothing = named.clone();
    of_nothing["pause"].as_object_mut().unwrap().remove("alert");
    refused(&of_nothing, &["pause.alert"]);
    let mut by_itself = json_of(&pause("TW-FIL-007"));
    by_itself["pause"]["others"] = json!(1);
    refused(&by_itself, &["pause.alert"]);
    // A theft is told apart from a ransomware, by what the process did.
    let mut other = theft;
    other["feature"] = json!("TW-RSP-005");
    refused(&other, &["TW-RSP-007"]);
}

#[test]
fn a_pause_says_which_process_and_why() {
    let value = json_of(&pause("TW-FIL-007"));
    assert_eq!(
        value["pause"],
        json!({"pid": 4242, "uid": 1000, "exe": "/tmp/x", "role": "writer", "by": "TW-FIL-007", "simulated": true})
    );
    let mut of_itself = value.clone();
    of_itself["pause"]["by"] = json!("TW-SELF-008");
    refused(&of_itself, &["pause.by"]);
    let mut of_another = value;
    of_another["feature"] = json!("TW-RSP-001");
    refused(&of_another, &["pause", "TW-RSP-005"]);
}

fn ban(address: Value) -> Alert {
    let ban = Ban {
        address,
        by: FeatureId::new("TW-IDN-001").unwrap(),
        until: at(604),
        times: 1,
        simulated: true,
    };
    alert("TW-RSP-001", false, Body::Ban(ban))
}

#[test]
fn a_ban_says_who_why_and_until_when() {
    let alert = ban(Value::Ip("203.0.113.7".parse().unwrap()));
    let value = json_of(&alert);
    assert_eq!(
        value["ban"],
        json!({
            "address": { "ip": "203.0.113.7" }, "by": "TW-IDN-001", "until": at(604),
            "times": 1, "simulated": true,
        })
    );
    // One IPv6 address is not enough, nor is a network with an address in it.
    let address = |address: Value| ban(address);
    invalid(&address(Value::Ip("2001:db8::7".parse().unwrap())), "/64");
    invalid(
        &address(Value::Ipv6Network("2001:db8::7".parse().unwrap())),
        "host bits zero",
    );
    invalid(&address(Value::Absent), "ban.address");
    for (key, bad, expected) in [
        ("times", json!(0), "ban.times"),
        ("by", json!("TW-SELF-008"), "ban.by"),
        ("by", json!("TW-RSP-001"), "ban.by"),
        ("rule", json!("x"), "rule"),
    ] {
        let mut value = value.clone();
        value["ban"][key] = bad;
        refused(&value, &[expected]);
    }
}

#[test]
fn every_body_round_trips_with_the_schema_first() {
    for alert in every_body() {
        let json = alert.to_json().unwrap();
        assert!(json.starts_with(r#"{"schema":"tw.alert/"#), "{json}");
        assert_eq!(Alert::from_json(json.as_bytes()).unwrap(), alert, "{json}");
    }
    assert_eq!(ALERT_SCHEMAS, ["tw.alert/1", "tw.alert/2", "tw.alert/3"]);
}

#[test]
fn the_json_form_is_the_one_adr_0013_shows() {
    let value = json!({
        "schema": "tw.alert/1",
        "id": id(100).to_string(),
        "time": "2026-12-18T10:00:03.12Z",
        "host": "srv-01",
        "feature": "TW-IDN-001",
        "severity": "high",
        "title": "Five failed logins from one source in two minutes",
        "rule": { "file": "identity/TW-IDN-001.toml", "sha256": HASH },
        "suppressed": { "count": 312, "since": "2026-12-18T09:59:03Z" },
        "detection": {
            "key": [{ "field": "target.source_ip", "value": { "ip": "203.0.113.7" } }],
            "first": "2026-12-18T10:00:01Z",
            "last": "2026-12-18T10:00:03Z",
            "count": 5,
            "repeat": false,
            "events": [id(1).to_string(), id(2).to_string()],
            "trigger": id(2).to_string(),
            "collected": [{
                "field": "target.user",
                "values": [
                    { "value": { "text": "root" }, "cut": false },
                    { "value": { "text": [255, 0, 97] }, "cut": false },
                    { "value": "absent", "cut": false },
                    { "value": { "integer": 22 }, "cut": false },
                    { "value": { "ipv6_network": "2001:db8:1:2::" }, "cut": false }
                ],
                "others": 3
            }]
        }
    });
    let alert = Alert::from_json(value.to_string().as_bytes()).unwrap();
    assert_eq!(alert.severity, Severity::High);
    assert_eq!(alert.rule.as_ref().unwrap().sha256.to_string(), HASH);
    let Body::Detection(detection) = &alert.body else {
        panic!("not a detection");
    };
    let values: Vec<&Value> = detection.collected[0]
        .values
        .iter()
        .map(|v| &v.value)
        .collect();
    assert_eq!(
        values,
        [
            &text("root"),
            &Value::Text(RawText::new(vec![255, 0, 97]).unwrap()),
            &Value::Absent,
            &Value::Integer(22),
            &Value::Ipv6Network("2001:db8:1:2::".parse().unwrap()),
        ]
    );
    // Written back the same way.
    assert_eq!(json_of(&alert), value);
}

#[test]
fn decoding_is_strict() {
    let good = json_of(&brute_force());
    let with = |path: &[&str], new: Json| {
        let mut value = good.clone();
        let mut at = &mut value;
        for key in &path[..path.len() - 1] {
            at = &mut at[*key];
        }
        at[path[path.len() - 1]] = new;
        value
    };
    refused(&with(&["note"], json!("x")), &["unknown field `note`"]);
    refused(
        &with(&["detection", "note"], json!(1)),
        &["unknown field `note`"],
    );
    refused(
        &with(&["schema"], json!("tw.alert/4")),
        &["tw.alert/4", "tw.alert/1", "tw.alert/3"],
    );
    refused(
        &with(&["severity"], json!("urgent")),
        &["unknown variant `urgent`"],
    );
    refused(&with(&["feature"], json!("TW-idn-001")), &["feature"]);
    refused(
        &with(&["rule", "sha256"], json!(&HASH[1..])),
        &["64 hexadecimal"],
    );
    refused(
        &with(&["rule", "sha256"], json!(HASH.to_uppercase())),
        &["64 hexadecimal"],
    );
    let mut no_schema = good.clone();
    no_schema.as_object_mut().unwrap().remove("schema");
    refused(&no_schema, &["missing field `schema`"]);
    let mut no_body = good.clone();
    no_body.as_object_mut().unwrap().remove("detection");
    refused(&no_body, &["exactly one body"]);
    let two = with(
        &["suppression"],
        json!({
            "count": 1,
            "first": "2026-12-18T10:00:00Z",
            "last": "2026-12-18T10:00:00Z",
            "keys": []
        }),
    );
    refused(&two, &["exactly one body"]);
    let mut host_bits = good.clone();
    host_bits["detection"]["key"][0]["value"] = json!({"ipv6_network": "2001:db8:1:2::1"});
    refused(&host_bits, &["host bits"]);
    let text = good.to_string();
    let duplicated = text.replacen(r#""count":5"#, r#""count":5,"count":6"#, 1);
    assert!(Alert::from_json(duplicated.as_bytes()).is_err());
}

#[test]
fn the_reserved_ids_are_exactly_those_of_the_self_alert_bodies() {
    // `every_body` must hold every kind of body: a new variant fails to compile here until it
    // is added there.
    let mut kinds: Vec<usize> = every_body()
        .iter()
        .map(|alert| match alert.body {
            Body::Detection(_) => 0,
            Body::Suppression(_) => 1,
            Body::StateFull(_) => 2,
            Body::EventsDropped(_) => 3,
            Body::RulesRefused(_) => 4,
            Body::AlertsNotWritten(_) => 5,
            Body::JournalRestarted(_) => 6,
            Body::Ban(_) => 7,
            Body::Pause(_) => 8,
            Body::Network(_) => 9,
        })
        .collect();
    kinds.sort_unstable();
    kinds.dedup();
    assert_eq!(kinds, (0..10).collect::<Vec<_>>());
    let mut used: Vec<&str> = every_body()
        .iter()
        .filter_map(|alert| alert.body.self_feature())
        .collect();
    used.sort_unstable();
    used.dedup();
    let mut reserved = SELF_FEATURES.to_vec();
    reserved.sort_unstable();
    assert_eq!(
        used, reserved,
        "update SELF_FEATURES with the new self alert (ADR 0013)"
    );
}

#[test]
fn the_body_must_match_the_feature_and_the_rule() {
    let mut value = json_of(&every_body()[3]);
    value["feature"] = json!("TW-IDN-001");
    refused(&value, &["state_full", "TW-SELF-008"]);
    let mut value = json_of(&brute_force());
    value.as_object_mut().unwrap().remove("rule");
    refused(&value, &["`rule`"]);
    let mut value = json_of(&every_body()[6]);
    value["rule"] = json!({ "file": "a.toml", "sha256": HASH });
    refused(&value, &["`rule`"]);
    for feature in SELF_FEATURES {
        invalid(
            &alert(feature, true, Body::Detection(detection())),
            "Tracewarden's own alerts",
        );
    }
    // Other TW-SELF IDs remain open to rules, such as a rule that watches Tracewarden's files.
    alert("TW-SELF-001", true, Body::Detection(detection()))
        .to_json()
        .unwrap();
}

#[test]
fn every_limit_is_checked_when_encoding_and_decoding() {
    let mut cases: Vec<(Alert, &str)> = Vec::new();
    let mut push = |edit: &dyn Fn(&mut Alert, &mut Detection), expected: &'static str| {
        let mut alert = brute_force();
        let mut body = detection();
        edit(&mut alert, &mut body);
        alert.body = Body::Detection(body);
        cases.push((alert, expected));
    };
    push(&|a, _| a.title = String::new(), "title");
    push(&|a, _| a.title = "t".repeat(MAX_TITLE_BYTES + 1), "title");
    push(
        &|a, _| {
            a.rule = Some(RuleRef {
                file: RawText::new("f".repeat(MAX_FILE_BYTES + 1)).unwrap(),
                sha256: HASH.parse().unwrap(),
                severity: None,
            });
        },
        "rule.file",
    );
    push(&|_, d| d.events.clear(), "detection.events");
    push(
        &|_, d| d.events = (0..=MAX_EVENTS as u128).map(id).collect(),
        "detection.events",
    );
    push(
        &|_, d| d.key = vec![d.key[0].clone(); MAX_KEY_FIELDS + 1],
        "detection.key",
    );
    push(
        &|_, d| d.key[0].value = text(&"k".repeat(MAX_KEY_TEXT_BYTES + 1)),
        "detection.key",
    );
    push(&|_, d| d.key[0].field = "Target.User".to_owned(), "field");
    push(&|_, d| d.key[0].field = String::new(), "field");
    push(&|_, d| d.key[0].field = "f".repeat(65), "field");
    push(
        &|_, d| d.collected[0].field = "target user".to_owned(),
        "field",
    );
    push(
        &|_, d| d.collected = vec![d.collected[0].clone(); MAX_COLLECTED_FIELDS + 1],
        "detection.collected",
    );
    push(
        &|_, d| {
            let one = d.collected[0].values[0].clone();
            d.collected[0].values = vec![one; MAX_COLLECTED_VALUES + 1];
        },
        "detection.collected",
    );
    push(
        &|_, d| d.collected[0].values[0].value = text(&"u".repeat(MAX_COLLECTED_TEXT_BYTES + 1)),
        "detection.collected",
    );
    // The highest and lowest host bits.
    for host in ["2001:db8:0:0:8000::", "2001:db8::1"] {
        let network = Value::Ipv6Network(host.parse().unwrap());
        push(&move |_, d| d.key[0].value = network.clone(), "host bits");
    }
    for (alert, expected) in &cases {
        invalid(alert, expected);
    }
    let refusals = RulesRefused {
        loaded: 0,
        refused: vec![
            Refused {
                file: RawText::new("a.toml").unwrap(),
                reason: "r".to_owned(),
            };
            MAX_REFUSED + 1
        ],
        more: 0,
    };
    invalid(
        &alert("TW-SELF-009", false, Body::RulesRefused(refusals)),
        "rules_refused.refused",
    );
    let refusal = |file: usize, reason: usize| {
        let refused = Refused {
            file: RawText::new("f".repeat(file)).unwrap(),
            reason: "r".repeat(reason),
        };
        alert(
            "TW-SELF-009",
            false,
            Body::RulesRefused(RulesRefused {
                loaded: 0,
                refused: vec![refused],
                more: 0,
            }),
        )
    };
    text_limits("rules_refused.refused", MAX_FILE_BYTES, |n| refusal(n, 1));
    text_limits("rules_refused.refused", MAX_REASON_BYTES, |n| refusal(1, n));
    let restart = |quarantine: usize, reason: usize, last_seq: Option<u64>| {
        let restart = JournalRestarted {
            quarantine: "q".repeat(quarantine),
            last_seq,
            last_hash: None,
            reason: "r".repeat(reason),
        };
        alert("TW-SELF-006", false, Body::JournalRestarted(restart))
    };
    text_limits("journal_restarted.quarantine", MAX_REASON_BYTES, |n| {
        restart(n, 1, None)
    });
    text_limits("journal_restarted.reason", MAX_REASON_BYTES, |n| {
        restart(1, n, None)
    });
    invalid(&restart(1, 1, Some(1)), "last_seq");
    // The same limits on decoding: an over-long collected value written by hand.
    let mut value = json_of(&brute_force());
    value["detection"]["collected"][0]["values"][0]["value"] =
        json!({ "text": "u".repeat(MAX_COLLECTED_TEXT_BYTES + 1) });
    refused(&value, &["detection.collected"]);
    let mut value = json_of(&brute_force());
    value["detection"]["events"] = json!([]);
    refused(&value, &["detection.events"]);
}

#[test]
fn a_suppression_names_at_most_32_keys_and_no_more_alerts_than_it_counts() {
    // A rule without a window has no key to name.
    suppressing(9, Vec::new()).to_json().unwrap();
    suppressing(32, vec![held_key(1); MAX_HELD_KEYS])
        .to_json()
        .unwrap();
    let keys = "suppression.keys";
    invalid(&suppressing(99, vec![held_key(1); MAX_HELD_KEYS + 1]), keys);
    suppressing(5, vec![held_key(2), held_key(3)])
        .to_json()
        .unwrap();
    invalid(&suppressing(4, vec![held_key(2), held_key(3)]), "at most");
    invalid(
        &suppressing(u64::MAX - 1, vec![held_key(u64::MAX), held_key(3)]),
        "at most",
    );
    invalid(&suppressing(4, vec![held_key(0)]), "was held back");
    let edited = |edit: &dyn Fn(&mut HeldKey)| {
        let mut held = held_key(1);
        edit(&mut held);
        suppressing(1, vec![held])
    };
    invalid(&edited(&|held| held.key.clear()), keys);
    edited(&|held| held.key = vec![held.key[0].clone(); MAX_KEY_FIELDS])
        .to_json()
        .unwrap();
    invalid(
        &edited(&|held| held.key = vec![held.key[0].clone(); MAX_KEY_FIELDS + 1]),
        keys,
    );
    invalid(&edited(&|held| held.key[0].field = "A".to_owned()), "field");
    edited(&|held| held.key[0].value = text(&"u".repeat(MAX_HELD_TEXT_BYTES)))
        .to_json()
        .unwrap();
    invalid(
        &edited(&|held| held.key[0].value = text(&"u".repeat(MAX_HELD_TEXT_BYTES + 1))),
        keys,
    );
    // Checked on decoding too, and `keys` is required.
    let mut value = json_of(&suppressing(1, vec![held_key(1)]));
    value["suppression"]["count"] = json!(0);
    refused(&value, &["at most"]);
    value["suppression"].as_object_mut().unwrap().remove("keys");
    refused(&value, &["missing field `keys`"]);
}

#[test]
fn text_that_is_not_utf8_is_kept_exactly() {
    let mut alert = brute_force();
    let name = vec![0xff, 0x1b, b'[', b'2', b'J'];
    if let Body::Detection(detection) = &mut alert.body {
        detection.collected[0].values[0].value = Value::Text(RawText::new(name.clone()).unwrap());
    }
    let json = alert.to_json().unwrap();
    assert!(json.contains("[255,27,91,50,74]"), "{json}");
    assert_eq!(Alert::from_json(json.as_bytes()).unwrap(), alert);
}

/// `\u{1}` is written `\u0001` in JSON: 6 bytes for 1, the worst expansion there is.
fn worst(len: usize) -> RawText {
    RawText::new("\u{1}".repeat(len)).unwrap()
}

fn worst_field() -> String {
    "f".repeat(64)
}

#[test]
fn the_largest_alerts_fit_in_the_bound() {
    let value = CollectedValue {
        value: Value::Text(worst(MAX_COLLECTED_TEXT_BYTES)),
        cut: true,
    };
    let detection = Detection {
        key: vec![
            KeyField {
                field: worst_field(),
                value: Value::Text(worst(MAX_KEY_TEXT_BYTES)),
            };
            MAX_KEY_FIELDS
        ],
        first: at(-10_000_000_000),
        last: at(-10_000_000_000),
        count: u64::MAX,
        repeat: true,
        events: (0..MAX_EVENTS as u128).map(id).collect(),
        trigger: id(0),
        collected: vec![
            Collected {
                field: worst_field(),
                values: vec![value; MAX_COLLECTED_VALUES],
                others: u32::MAX,
            };
            MAX_COLLECTED_FIELDS
        ],
    };
    let mut largest = alert("TW-IDN-001", true, Body::Detection(detection));
    largest.title = "\u{1}".repeat(MAX_TITLE_BYTES);
    largest.host = Hostname::new("\u{1}".repeat(Hostname::MAX_LEN)).unwrap();
    largest.rule = Some(RuleRef {
        file: worst(MAX_FILE_BYTES),
        sha256: HASH.parse().unwrap(),
        severity: None,
    });
    largest.suppressed = Some(Suppressed {
        count: u64::MAX,
        since: at(0),
    });
    let refused = RulesRefused {
        loaded: u32::MAX,
        refused: vec![
            Refused {
                file: worst(MAX_FILE_BYTES),
                reason: "\u{1}".repeat(MAX_REASON_BYTES),
            };
            MAX_REFUSED
        ],
        more: u32::MAX,
    };
    let mut refusals = alert("TW-SELF-009", false, Body::RulesRefused(refused));
    refusals.title = "\u{1}".repeat(MAX_TITLE_BYTES);
    for alert in [largest, refusals] {
        let json = alert.to_json().unwrap();
        println!("worst-case alert: {} bytes", json.len());
        assert!(json.len() <= MAX_ALERT_JSON_BYTES, "{} bytes", json.len());
        // The worst case must be a real stress of the bound, not a small alert.
        assert!(
            json.len() > MAX_ALERT_JSON_BYTES * 3 / 4,
            "{} bytes",
            json.len()
        );
        assert_eq!(Alert::from_json(json.as_bytes()).unwrap(), alert);
    }
}

#[test]
fn the_largest_suppression_fits_in_the_bound() {
    let held = HeldKey {
        key: vec![
            HeldField {
                field: worst_field(),
                value: Value::Text(worst(MAX_HELD_TEXT_BYTES)),
                cut: false,
            };
            MAX_KEY_FIELDS
        ],
        count: u64::MAX / 32,
    };
    let mut largest = suppressing(u64::MAX, vec![held; MAX_HELD_KEYS]);
    largest.title = "\u{1}".repeat(MAX_TITLE_BYTES);
    let json = largest.to_json().unwrap();
    assert!(json.len() > 100 * 1024, "{} bytes", json.len());
    assert!(json.len() <= MAX_ALERT_JSON_BYTES, "{} bytes", json.len());
    assert_eq!(Alert::from_json(json.as_bytes()).unwrap(), largest);
}

#[test]
fn a_payload_over_the_bound_is_refused_before_decoding() {
    let padded = format!(
        "{}{}",
        brute_force().to_json().unwrap(),
        " ".repeat(MAX_ALERT_JSON_BYTES)
    );
    let message = Alert::from_json(padded.as_bytes()).unwrap_err().to_string();
    assert!(message.contains("larger than"), "{message}");
}

#[test]
fn severities_are_ordered_and_named() {
    let all = [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ];
    assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
    let names: Vec<&str> = all.iter().map(|s| s.as_str()).collect();
    assert_eq!(names, ["info", "low", "medium", "high", "critical"]);
    assert_eq!(Severity::Critical.to_string(), "critical");
}

#[test]
fn hashes_and_feature_ids_parse_strictly() {
    let hash: Sha256 = HASH.parse().unwrap();
    assert_eq!(hash.to_string(), HASH);
    assert_eq!(Sha256::from_bytes(*hash.as_bytes()), hash);
    for bad in ["", &HASH[2..], &format!("{HASH}0"), &HASH.replace('9', "g")] {
        assert!(bad.parse::<Sha256>().is_err(), "{bad}");
    }
    for good in ["TW-IDN-001", "TW-SELF-010", "TW-AB-999", "TW-ABCDE-000"] {
        assert_eq!(FeatureId::new(good).unwrap().as_str(), good);
    }
    for bad in [
        "TW-A-001",
        "TW-ABCDEF-001",
        "TW-IDN-01",
        "TW-IDN-0001",
        "tw-IDN-001",
        "TW-IDN-0a1",
    ] {
        assert!(FeatureId::new(bad).is_err(), "{bad}");
    }
}

fn arb_value() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Absent),
        proptest::collection::vec(any::<u8>(), 0..=MAX_COLLECTED_TEXT_BYTES)
            .prop_map(|bytes| Value::Text(RawText::new(bytes).unwrap())),
        any::<u64>().prop_map(Value::Integer),
        any::<[u8; 4]>().prop_map(|b| Value::Ip(IpAddr::from(b))),
        any::<u64>().prop_map(|net| Value::Ipv6Network(Ipv6Addr::from(u128::from(net) << 64))),
    ]
}

proptest! {
    #[test]
    fn any_valid_detection_round_trips(
        key in proptest::collection::vec(arb_value(), 0..=MAX_KEY_FIELDS),
        values in proptest::collection::vec((arb_value(), any::<bool>()), 0..=MAX_COLLECTED_VALUES),
        events in 1..=MAX_EVENTS,
        count in any::<u64>(),
        repeat in any::<bool>(),
    ) {
        let detection = Detection {
            key: key.into_iter().map(|value| KeyField { field: "target.user".to_owned(), value }).collect(),
            first: at(0),
            last: at(1),
            count,
            repeat,
            events: (0..events as u128).map(id).collect(),
            trigger: id(0),
            collected: vec![Collected {
                field: "target.user".to_owned(),
                values: values.into_iter().map(|(value, cut)| CollectedValue { value, cut }).collect(),
                others: 0,
            }],
        };
        let alert = alert("TW-IDN-001", true, Body::Detection(detection));
        let json = alert.to_json().unwrap();
        prop_assert_eq!(Alert::from_json(json.as_bytes()).unwrap(), alert);
    }
}
