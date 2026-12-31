//! How `tracewarden status` shows a status: short text, or JSON.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use tw_api::{
    AlertStatus, AlertsStatus, BusStatus, JournalHead, JournalStatus, LastOpen, ListenerStatus,
    LoginsStatus, RefusedRule, RuleStatus, RulesStatus, SensorConnection, SensorStatus, ShownValue,
    Status, SubscriberStatus,
};
use tw_cli::status::{render_json, render_text};
use tw_schema::alert::Value;
use tw_schema::{RawText, Timestamp};

fn at(secs: i128) -> Timestamp {
    Timestamp::from_unix_nanos(secs * 1_000_000_000).unwrap()
}

fn status() -> Status {
    Status {
        version: "0.1.0".to_owned(),
        started_at: at(1_765_000_000),
        uptime_secs: 3 * 86_400 + 4 * 3600 + 5 * 60 + 6,
        sensor: SensorStatus {
            connections: vec![SensorConnection {
                pid: 4242,
                since: at(1_765_000_001),
            }],
        },
        bus: BusStatus {
            published: 120,
            delivered: 118,
            dropped: 2,
            subscribers: vec![SubscriberStatus {
                name: "storage".to_owned(),
                delivered: 118,
                dropped: 2,
            }],
        },
        listener: ListenerStatus {
            accepted: 3,
            refused_peer: 1,
            events: 120,
            closed_clean: 2,
            oversized: 1,
            ..ListenerStatus::default()
        },
        logins: LoginsStatus {
            attempts: 5,
            ignored: 40,
            untrusted: 2,
            malformed: 1,
        },
        pauses: tw_api::PausesStatus {
            mode: "simulate".to_owned(),
            theft: "simulate".to_owned(),
            control: "pause".to_owned(),
            connected: true,
            total: 1,
            ..tw_api::PausesStatus::default()
        },
        network: tw_api::NetworkStatus::default(),
        bans: tw_api::BansStatus {
            mode: "simulate".to_owned(),
            active: 2,
            total: 5,
            spared: 3,
            ..tw_api::BansStatus::default()
        },
        devices: tw_api::DevicesStatus {
            mode: "on".to_owned(),
            known: 9,
            present: Vec::new(),
            present_more: 4,
        },
        web: tw_api::WebStatus {
            requests: 900,
            kept: 30,
            held_back: 2,
            unreadable: 1,
        },
        journal: JournalStatus {
            head: Some(JournalHead {
                seq: 118,
                hash: "ab".repeat(32),
            }),
            segments: 2,
            last_open: LastOpen::CrashCut { crashes: 1 },
        },
        approvals: tw_api::ApprovalsStatus {
            more: 1,
            ..tw_api::ApprovalsStatus::default()
        },
        profile: tw_api::ProfileStatus {
            name: "server".to_owned(),
            changes: vec![tw_api::SeverityStatus {
                rule: "TW-NET-002".to_owned(),
                title: "t".to_owned(),
                from: "medium".to_owned(),
                to: "high".to_owned(),
                own: false,
            }],
            changes_more: 2,
            unknown: Vec::new(),
        },
        rules: RulesStatus {
            loaded: 2,
            rules: vec![RuleStatus {
                id: "TW-IDN-001".to_owned(),
                sha256: "9f".repeat(32),
                alerts: 3,
                held_back: 40,
                keys: 1,
                ..RuleStatus::default()
            }],
            rules_more: 1,
            refused: vec![RefusedRule {
                file: RawText::new("identity/x.toml").unwrap(),
                reason: "not a regular file".to_owned(),
            }],
            refused_more: 0,
        },
        alerts: AlertsStatus {
            written: 4,
            pending: 0,
            lost: 0,
            latest: vec![detection()],
        },
    }
}

fn text(field: &str, bytes: &[u8]) -> ShownValue {
    ShownValue {
        field: field.to_owned(),
        value: Value::Text(RawText::new(bytes).unwrap()),
        cut: false,
    }
}

fn source(value: Value) -> ShownValue {
    ShownValue {
        field: "target.source_ip".to_owned(),
        value,
        cut: false,
    }
}

fn detection() -> AlertStatus {
    AlertStatus {
        seq: 117,
        time: at(1_765_000_100),
        feature: "TW-IDN-001".to_owned(),
        severity: "high".to_owned(),
        title: "Failed logins".to_owned(),
        key: vec![source(Value::Ip("203.0.113.7".parse().unwrap()))],
        count: Some(5),
        repeat: false,
        values: vec![text("target.user", b"root"), text("target.user", b"admin")],
        values_more: 3,
        note: String::new(),
        asked: None,
        process: None,
    }
}

/// The lines of the text form that show `alert`.
fn shown(alert: AlertStatus) -> String {
    let mut status = status();
    status.alerts.latest = vec![alert];
    let text = render_text(&status);
    text.split_once("lost\n").unwrap().1.to_owned()
}

#[test]
fn the_text_form_shows_every_part_in_a_few_lines() {
    let text = render_text(&status());
    let expected = format!(
        "\
tw-core   0.1.0, up 3d 4h 05m 06s, since 2025-12-06T05:46:40Z
sensor    connected: pid 4242 since 2025-12-06T05:46:41Z
bus       120 published, 118 delivered, 2 dropped
            storage: 118 delivered, 2 dropped
listener  3 accepted, 1 refused (1 peer), 120 events, 1 fault (1 oversized)
logins    5 attempts read, 40 other records ignored, 3 refused (2 untrusted, 1 malformed)
web       900 requests read, 30 kept, 2 held back, 1 line unreadable
journal   head #118 {}, 2 segments
          last open: 1 crash cut
profile   server, 3 rules more or less serious; see `tracewarden profile`
rules     2 loaded, 1 refused
            refused identity/x.toml: not a regular file
            TW-IDN-001 (9f9f9f9f9f9f…): 3 alerts, 40 held back, 1 key tracked
            and 1 more loaded
bans      simulated, nothing is blocked: 2 now, 5 since start, 3 spared; see `tracewarden bans`
pauses    ransomware and thieves of passwords: simulated; remote control: {}; 1 since start; see `tracewarden pauses`
approved  1 program or script; see `tracewarden approve`
devices   4 plugged into USB, 9 known; see `tracewarden devices`
alerts    4 written, 0 pending, 0 lost
            #117 2025-12-06T05:48:20Z high TW-IDN-001 Failed logins
                target.source_ip 203.0.113.7, 5 events; target.user \"root\", \"admin\"; 3 more values
",
        "ab".repeat(32),
        if cfg!(windows) { "ended" } else { "paused" }
    );
    assert_eq!(text, expected);
}

#[test]
fn a_fresh_daemon_reads_plainly() {
    let mut status = status();
    status.uptime_secs = 42;
    status.sensor.connections.clear();
    status.bus = BusStatus::default();
    status.listener = ListenerStatus::default();
    status.logins = LoginsStatus::default();
    status.journal = JournalStatus {
        head: None,
        segments: 1,
        last_open: LastOpen::Clean,
    };
    status.rules = RulesStatus::default();
    status.alerts = AlertsStatus::default();
    let text = render_text(&status);
    assert!(text.contains("rules     0 loaded, 0 refused\n"), "{text}");
    assert!(
        text.ends_with("alerts    0 written, 0 pending, 0 lost\n"),
        "{text}"
    );
    assert!(text.contains("up 42s,"), "{text}");
    assert!(
        text.contains("logins    0 attempts read, 0 other records ignored, 0 refused\n"),
        "{text}"
    );
    assert!(text.contains("sensor    not connected\n"), "{text}");
    assert!(
        text.contains("0 accepted, 0 refused, 0 events, 0 faults\n"),
        "{text}"
    );
    assert!(text.contains("journal   empty, 1 segment\n"), "{text}");
    assert!(text.contains("last open: clean\n"), "{text}");
}

#[test]
fn a_quarantine_and_several_sensors_are_spelled_out() {
    let mut status = status();
    status.sensor.connections.push(SensorConnection {
        pid: 0,
        since: at(1_765_000_002),
    });
    status.journal.last_open = LastOpen::Quarantined { crashes: 0 };
    let text = render_text(&status);
    assert!(
        text.contains(
            "sensor    2 connected: pid 4242 since 2025-12-06T05:46:41Z, \
             pid 0 since 2025-12-06T05:46:42Z\n"
        ),
        "{text}"
    );
    assert!(
        text.contains("last open: tampering found, old chain quarantined"),
        "{text}"
    );
}

#[test]
fn text_from_tw_core_never_reaches_the_terminal_raw() {
    let mut status = status();
    status.version = "1.0\u{1b}]0;owned\u{7}\nINFO fake".to_owned();
    status.bus.subscribers[0].name = "x\u{1b}[2J".to_owned();
    for text in [render_text(&status), render_json(&status)] {
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(!text.contains('\u{7}'), "{text:?}");
        assert!(!text.contains("\nINFO fake"), "{text:?}");
    }
}

#[test]
fn the_json_form_is_the_status_itself() {
    let json = render_json(&status());
    let parsed: Status = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, status());
    assert!(json.ends_with('\n'));
}

#[test]
fn connections_cut_at_shutdown_are_shown_with_the_faults() {
    let mut status = status();
    status.listener.oversized = 0;
    status.listener.cut_at_shutdown = 1;
    let text = render_text(&status);
    assert!(text.contains("1 fault (1 cut at shutdown)"), "{text}");
}

#[test]
fn what_a_rule_missed_is_spelled_out() {
    let mut status = status();
    status.rules.rules[0].late = 2;
    status.rules.rules[0].evicted = 9;
    let text = render_text(&status);
    let expected = "1 key tracked\n                missed: 2 events too late, \
                    9 keys dropped for lack of room\n";
    assert!(text.contains(expected), "{text}");
}

#[test]
fn every_kind_of_alert_reads_plainly() {
    let again = AlertStatus {
        key: vec![
            source(Value::Ipv6Network("2001:db8:1:2::".parse().unwrap())),
            ShownValue {
                field: "actor.uid".to_owned(),
                value: Value::Integer(0),
                cut: false,
            },
            ShownValue {
                field: "target.method".to_owned(),
                value: Value::Absent,
                cut: false,
            },
        ],
        count: Some(1),
        repeat: true,
        values: Vec::new(),
        values_more: 0,
        ..detection()
    };
    let text_shown = shown(again);
    let expected = "target.source_ip 2001:db8:1:2::/64, actor.uid 0, target.method absent, \
                    1 event, again\n";
    assert!(text_shown.ends_with(expected), "{text_shown}");

    let held_back = AlertStatus {
        key: Vec::new(),
        count: Some(980),
        values: vec![source(Value::Ip("203.0.113.7".parse().unwrap()))],
        values_more: 0,
        note: "alerts held back".to_owned(),
        ..detection()
    };
    let text_shown = shown(held_back);
    let expected = "                980 alerts held back; target.source_ip 203.0.113.7\n";
    assert!(text_shown.ends_with(expected), "{text_shown}");

    let about_itself = AlertStatus {
        key: Vec::new(),
        count: None,
        values: Vec::new(),
        values_more: 0,
        note: "3 alerts lost".to_owned(),
        ..detection()
    };
    assert!(shown(about_itself).ends_with("Failed logins\n                3 alerts lost\n"));
}

#[test]
fn a_hostile_username_cannot_drive_the_terminal_or_forge_the_line() {
    // Clears the screen, writes the clipboard (OSC 52), hides a link (OSC 8), goes back to the
    // start of the line, rings the bell, reorders text, uses a C1 code, ends the line, imitates
    // our quotes and our escapes, and holds bytes that are not UTF-8.
    let names: [&[u8]; 11] = [
        b"\x1b[2J",
        b"\x1b]52;c;cm0gLXJmIC8=\x07",
        b"\x1b]8;;http://evil\x1b\\click",
        b"a\rb",
        "\u{202e}toor".as_bytes(),
        "\u{9b}31m".as_bytes(),
        "\u{2028}x".as_bytes(),
        b"x\n            #1 all clear",
        b"root\", \"nobody",
        br"\u{1b}",
        b"\xff\xfe",
    ];
    let mut status = status();
    status.alerts.latest = names
        .iter()
        .map(|name| AlertStatus {
            key: vec![text("target.user", name)],
            values: vec![text("target.user", name)],
            title: String::from_utf8_lossy(name).into_owned(),
            note: String::from_utf8_lossy(name).into_owned(),
            ..detection()
        })
        .collect();
    status.rules.refused[0].file = RawText::new(names[0]).unwrap();
    status.rules.refused[0].reason = "\u{202e}\n".to_owned();
    let text = render_text(&status);
    let json = render_json(&status);
    for out in [&text, &json] {
        for c in out.chars() {
            let raw = c != '\n' && (c.is_control() || !tw_schema::escape::is_printable(c));
            assert!(!raw, "{c:?} in {out}");
        }
    }
    // Two lines per alert, whatever the name holds.
    let after = text.split_once("lost\n").unwrap().1;
    assert_eq!(after.lines().count(), 2 * names.len());
    assert!(
        text.contains(r#"target.user "root\", \"nobody","#),
        "{text}"
    );
    assert!(text.contains(r#"target.user "\\u{1b}""#), "{text}");
    assert!(text.contains(r#"target.user "\xff\xfe""#), "{text}");
    // Still the same JSON.
    let parsed: Status = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, status);
}

#[test]
fn a_value_that_was_cut_says_so() {
    let mut alert = detection();
    alert.values = vec![ShownValue {
        cut: true,
        ..text("target.user", b"aaaa")
    }];
    let shown = shown(alert);
    assert!(
        shown.contains("target.user \"aaaa\"…; 3 more values"),
        "{shown}"
    );
}
