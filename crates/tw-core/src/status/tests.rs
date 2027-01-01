use std::path::PathBuf;

use tw_api::{MAX_RESPONSE_BYTES, Response};
use tw_schema::alert::{
    Collected, CollectedValue, Detection, FeatureId, HeldField, JournalRestarted, KeyField,
    RuleRef, Severity, Sha256, Suppression,
};
use tw_schema::{EventId, Hostname};

use super::*;
use crate::rules::RefusedFile;

fn time(secs: i128) -> Timestamp {
    Timestamp::from_unix_nanos(secs * 1_000_000_000).unwrap()
}

fn text(bytes: impl Into<Vec<u8>>) -> Value {
    Value::Text(RawText::new(bytes.into()).unwrap())
}

fn alert(body: Body) -> Alert {
    Alert {
        id: EventId::generate(),
        time: time(1_797_000_000),
        host: Hostname::new("srv-01").unwrap(),
        feature: FeatureId::new("TW-IDN-001").unwrap(),
        severity: Severity::High,
        title: "Failed logins".to_owned(),
        rule: Some(RuleRef {
            file: RawText::new("a.toml").unwrap(),
            sha256: Sha256::from_bytes([1; 32]),
            severity: None,
        }),
        suppressed: None,
        body,
    }
}

fn detection(users: &[&[u8]], others: u32) -> Alert {
    let values = users
        .iter()
        .map(|user| CollectedValue {
            value: text(*user),
            cut: false,
        })
        .collect();
    alert(Body::Detection(Detection {
        key: vec![KeyField {
            field: "target.source_ip".to_owned(),
            value: Value::Ip("203.0.113.7".parse().unwrap()),
        }],
        first: time(1),
        last: time(2),
        count: 5,
        repeat: true,
        events: vec![EventId::generate()],
        trigger: EventId::generate(),
        collected: vec![Collected {
            field: "target.user".to_owned(),
            values,
            others,
        }],
    }))
}

fn user(bytes: &[u8], cut: bool) -> ShownValue {
    ShownValue {
        field: "target.user".to_owned(),
        value: text(bytes),
        cut,
    }
}

#[test]
fn a_detection_is_shown_with_its_key_and_three_values() {
    let long = [b'u'; 129];
    let status = alert_status(42, &detection(&[b"root", &long, b"\xff", b"d", b"e"], 7));
    assert_eq!((status.seq, status.time), (42, time(1_797_000_000)));
    assert_eq!(
        (&status.feature[..], &status.severity[..], &status.title[..]),
        ("TW-IDN-001", "high", "Failed logins")
    );
    assert_eq!(status.key.len(), 1);
    assert_eq!(status.key[0].field, "target.source_ip");
    assert_eq!((status.count, status.repeat), (Some(5), true));
    let expected = [
        user(b"root", false),
        user(&[b'u'; 128], true),
        user(b"\xff", false),
    ];
    assert_eq!(status.values, expected);
    // Less of what takes more room in an answer.
    let odd = alert_status(1, &detection(&[&[0x1b; 65], &[0xff; 65]], 0));
    let expected = [user(&[0x1b; 64], true), user(&[0xff; 64], true)];
    assert_eq!(odd.values, expected);
    // Two more kept, and seven the rule had not kept.
    assert_eq!(status.values_more, 9);
    assert_eq!(status.note, "");
    // Three of each field.
    let mut two = detection(&[b"a", b"b", b"c", b"d"], 0);
    if let Body::Detection(body) = &mut two.body {
        let mut service = body.collected[0].clone();
        service.field = "target.service".to_owned();
        service.values.truncate(1);
        body.collected.push(service);
    }
    let status = alert_status(1, &two);
    let fields: Vec<&str> = status.values.iter().map(|v| &v.field[..]).collect();
    assert_eq!(
        fields,
        [
            "target.user",
            "target.user",
            "target.user",
            "target.service"
        ]
    );
    assert_eq!(status.values_more, 1);
    // A value the rule already cut stays marked, however short.
    let mut already = detection(&[b"x"], 0);
    if let Body::Detection(body) = &mut already.body {
        body.collected[0].values[0].cut = true;
    }
    let status = alert_status(1, &already);
    assert_eq!(status.values, [user(b"x", true)]);
    assert_eq!(status.values_more, 0);
}

#[test]
fn a_suppression_is_shown_with_some_of_its_keys() {
    let keys = (0..5)
        .map(|n| HeldKey {
            key: vec![HeldField {
                field: "target.user".to_owned(),
                value: text(format!("user{n}")),
                cut: false,
            }],
            count: 2,
        })
        .collect();
    let status = alert_status(
        1,
        &alert(Body::Suppression(Suppression {
            count: 980,
            first: time(1),
            last: time(2),
            keys,
        })),
    );
    assert_eq!((status.count, status.values_more), (Some(980), 2));
    assert_eq!(
        status.values,
        [
            user(b"user0", false),
            user(b"user1", false),
            user(b"user2", false)
        ]
    );
    assert_eq!(status.note, "alerts held back by the rate limits");
}

#[test]
fn an_alert_about_tracewarden_is_shown_as_a_note() {
    let body = Body::JournalRestarted(JournalRestarted {
        quarantine: "q".to_owned(),
        last_seq: None,
        last_hash: None,
        reason: "r".repeat(1000),
    });
    let status = alert_status(1, &alert(body));
    assert_eq!(status.count, None);
    assert!(status.note.starts_with("chain restarted: rrr"));
    assert_eq!(status.note.len(), 256);
}

/// A source over nothing that runs: the bus and the listener are gone.
fn source(rules: Vec<RuleStatus>, refused: Refused, alerts: AlertsStatus) -> StatusSource {
    let dir = tempfile::tempdir().unwrap();
    let bus = crate::EventBus::builder().build();
    let monitor = bus.monitor();
    let uid = tw_os::user_id();
    let listener = crate::listener::Listener::start(
        &dir.path().join("run").join("s.sock"),
        uid,
        bus,
        crate::listener::Memories::default(),
    )
    .unwrap();
    let view = listener.view();
    listener.stop();
    StatusSource {
        started_at: time(1),
        started: Instant::now(),
        bus: monitor,
        listener: view,
        journal: JournalStateView::default(),
        last_open: LastOpen::Clean,
        rules: RulesView::showing(rules),
        refused,
        alerts: AlertsView::showing(alerts),
        bans: crate::bans::BansView::default(),
        pauses: PausesView::default(),
        network: NetworkWatch::default(),
        devices: crate::devices::DevicesView::default(),
        profile: ProfileView::default(),
        approvals: ApprovalsView::default(),
    }
}

/// The rules that ship.
fn shipped() -> RulesLoad {
    let tree = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    RulesLoad {
        rules: tw_engine::load_tree(&tree, tw_engine::TreeKind::Rules).unwrap(),
        refused: Vec::new(),
    }
}

/// The configuration of a machine that is not root's, with `text` in it.
fn config(text: &str) -> CoreConfig {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, text).unwrap();
    CoreConfig::load(&path).unwrap()
}

#[test]
fn the_profile_gives_its_severities_to_the_rules_and_says_so() {
    let mut load = shipped();
    let config =
        config("profile = \"server\"\n[severity]\nTW-NET-019 = \"info\"\nTW-NET-700 = \"low\"\n");
    let mut source = source(Vec::new(), Refused::default(), AlertsStatus::default());
    source.profile = ProfileView::of(&config, &mut load);
    let profile = source.status().profile;
    assert_eq!((profile.name.as_str(), profile.changes_more), ("server", 0));
    assert_eq!(profile.unknown, ["TW-NET-700"]);
    let changed = |rule: &str| {
        let found = profile.changes.iter().find(|one| one.rule == rule)?;
        Some((found.from.as_str(), found.to.as_str(), found.own))
    };
    assert_eq!(changed("TW-NET-002"), Some(("medium", "high", false)));
    assert_eq!(changed("TW-NET-019"), Some(("low", "info", true)));
    assert_eq!(changed("TW-FIL-007"), None);
    let rule = load
        .rules
        .iter()
        .find(|one| one.rule.id().as_str() == "TW-NET-002");
    assert_eq!(rule.unwrap().rule.severity(), Severity::High);
}

fn rule(id: usize, alerts: u64, held_back: u64, keys: u64) -> RuleStatus {
    RuleStatus {
        id: format!("TW-IDN-{id:03}"),
        sha256: "ab".repeat(32),
        alerts,
        held_back,
        keys,
        ..RuleStatus::default()
    }
}

#[test]
fn the_most_active_rules_come_first() {
    let rules = vec![
        rule(1, 0, 0, 0),
        rule(2, 0, 0, 9),
        rule(3, 5, 0, 0),
        rule(4, 5, 1, 0),
        rule(5, 0, 0, 0),
        rule(6, 0, 9, 0),
    ];
    let status = source(rules, Refused::default(), AlertsStatus::default()).status();
    let ids: Vec<&str> = status.rules.rules.iter().map(|r| &r.id[7..]).collect();
    assert_eq!(ids, ["004", "003", "006", "002", "001", "005"]);
    assert_eq!((status.rules.loaded, status.rules.rules_more), (6, 0));
}

#[test]
fn the_largest_status_fits_in_an_answer_and_says_what_it_leaves_out() {
    // 1024 rules with the largest counters; 1100 files refused; 20 alerts whose every text is
    // control characters, which JSON writes as six bytes each.
    let huge = u64::MAX;
    let rules = (0..1024)
        .map(|n| RuleStatus {
            ahead: huge,
            too_old: huge,
            late: huge,
            evicted: huge,
            clock_reset: huge,
            ..rule(n % 1000, huge, huge, huge)
        })
        .collect();
    let dir = Path::new("/etc/tracewarden/rules");
    let load = RulesLoad {
        rules: Vec::new(),
        refused: (0..1100)
            .map(|n| RefusedFile {
                file: PathBuf::from(format!("{}/{}{n}", dir.display(), "\u{1}".repeat(250))),
                reason: "\u{1}".repeat(2000),
            })
            .collect(),
    };
    let refused = Refused::of(&load, dir);
    let worst = "\u{1}".repeat(128);
    let mut largest = detection(&[worst.as_bytes(); 32], u32::MAX);
    if let Body::Detection(body) = &mut largest.body {
        body.key = vec![
            KeyField {
                field: "f".repeat(64),
                value: text("\u{1}".repeat(4096)),
            };
            4
        ];
    }
    let alerts = AlertsStatus {
        written: huge,
        pending: huge,
        lost: huge,
        latest: vec![alert_status(huge, &largest); 20],
    };
    let mut source = source(rules, refused, alerts);
    // The owner has something to say of every rule, and of many that do not exist.
    let shipped_ids = shipped().rules;
    let named = shipped_ids.iter().map(|one| one.rule.id().to_string());
    let mut own = String::from("[severity]\n");
    for id in named.chain((100..900).map(|n| format!("TW-AAAAA-{n}"))) {
        own += &format!("{id} = \"info\"\n");
    }
    source.profile = ProfileView::of(&config(&own), &mut shipped());
    let device = tw_api::DeviceStatus {
        port: "1-2".to_owned(),
        vendor_id: "dead".to_owned(),
        product_id: "beef".to_owned(),
        vendor: Some(RawText::new([1; 64]).unwrap()),
        product: Some(RawText::new([0xff; 64]).unwrap()),
        kinds: vec!["keyboard".to_owned(); 7],
        new: true,
        since: Some(time(1)),
    };
    source.devices.show(tw_api::DevicesStatus {
        mode: "on".to_owned(),
        known: huge,
        present: vec![device; 127],
        present_more: 0,
    });
    let status = source.status();
    let profile = &status.profile;
    assert!(profile.changes.len() > 25, "{}", profile.changes.len());
    assert_eq!(
        profile.changes.len() as u64 + profile.changes_more,
        shipped_ids.len() as u64
    );
    assert!(!profile.unknown.is_empty());
    let devices = &status.devices;
    assert!(devices.present.len() >= 5);
    assert_eq!(devices.present.len() as u64 + devices.present_more, 127);

    let rules = &status.rules;
    assert_eq!(rules.loaded, 1024);
    assert!(rules.rules.len() > 45, "{}", rules.rules.len());
    assert_eq!(rules.rules.len() as u64 + rules.rules_more, 1024);
    assert!(!rules.refused.is_empty());
    assert_eq!(rules.refused.len() as u64 + rules.refused_more, 1100);
    assert!(status.alerts.latest.len() >= 5);
    let mut answer = Vec::new();
    tw_api::write_response(&mut answer, &Response::Status(Box::new(status))).unwrap();
    assert!(
        answer.len() > MAX_RESPONSE_BYTES * 3 / 4,
        "{}",
        answer.len()
    );
}

#[test]
fn twenty_ordinary_alerts_all_fit() {
    let latest = vec![alert_status(1, &detection(&[b"root", b"admin", b"test"], 0)); 20];
    assert_eq!(fit(latest, MAX_ALERTS_BYTES).len(), 20);
}
