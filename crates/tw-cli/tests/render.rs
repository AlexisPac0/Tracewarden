//! How `tracewarden status` shows a status: short text, or JSON.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use tw_api::{
    BusStatus, JournalHead, JournalStatus, LastOpen, ListenerStatus, SensorConnection,
    SensorStatus, Status, SubscriberStatus,
};
use tw_cli::status::{render_json, render_text};
use tw_schema::Timestamp;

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
        journal: JournalStatus {
            head: Some(JournalHead {
                seq: 118,
                hash: "ab".repeat(32),
            }),
            segments: 2,
            last_open: LastOpen::CrashCut { crashes: 1 },
        },
    }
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
journal   head #118 {}, 2 segments
          last open: 1 crash cut
",
        "ab".repeat(32)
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
    status.journal = JournalStatus {
        head: None,
        segments: 1,
        last_open: LastOpen::Clean,
    };
    let text = render_text(&status);
    assert!(text.contains("up 42s,"), "{text}");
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
