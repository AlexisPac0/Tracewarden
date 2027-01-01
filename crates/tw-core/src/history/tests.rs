#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::path::Path;

use tw_api::{MAX_RESPONSE_BYTES, Response, ShownValue};
use tw_schema::{
    Action, Change, Device, DeviceId, EventId, FileChange, FilePath, FileTarget, Hostname, Keyword,
    PortTarget, Privilege, Process, Protocol, RequestUri, Source, WebRequest,
};

use super::*;

/// 2026-12-23T10:10:00Z, the start of a slice.
const START: i128 = 1_798_020_600;

fn at(seconds: i128) -> Timestamp {
    Timestamp::from_unix_nanos((START + seconds) * 1_000_000_000).unwrap()
}

fn event(body: Body) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("pc").unwrap(),
        source: Source::new("test").unwrap(),
        action: Action::new("test").unwrap(),
        body,
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

fn act(target: Target) -> Event {
    let actor = Process {
        pid: 42,
        ppid: None,
        uid: 1000,
        exe: FilePath::new("/usr/bin/true").unwrap(),
    };
    event(Body::Act { actor, target })
}

fn opened(secret: Secret) -> Event {
    act(Target::File(FileTarget {
        path: FilePath::new("/dev/video0").unwrap(),
        secret: Some(secret),
        scrambled: false,
        script: None,
        assistant: None,
    }))
}

fn port() -> Event {
    act(Target::Port(PortTarget {
        protocol: Protocol::Tcp,
        address: "0.0.0.0".parse().unwrap(),
        number: 4444,
        is_new: true,
    }))
}

fn changed(privilege: Option<Privilege>) -> Event {
    event(Body::FileChange(FileChange {
        path: FilePath::new("/etc/passwd").unwrap(),
        change: Change::Deleted {
            before: tw_schema::FileState {
                kind: tw_schema::FileKind::File,
                sha256: None,
                size: 1,
                mode: tw_schema::FileMode::new(0o100_644),
                uid: 0,
                gid: 0,
            },
        },
        privilege,
    }))
}

fn device() -> Event {
    event(Body::Device(Device {
        port: Keyword::new("1-2").unwrap(),
        vendor_id: DeviceId::new(1),
        product_id: DeviceId::new(2),
        vendor: None,
        product: None,
        serial: None,
        kinds: std::iter::empty().collect(),
        is_new: false,
    }))
}

fn request() -> Event {
    event(Body::WebRequest(WebRequest {
        log: FilePath::new("/var/log/nginx/access.log").unwrap(),
        source: tw_schema::Remote::new("203.0.113.7".parse().unwrap(), None),
        verb: None,
        uri: RequestUri::truncating("/"),
        status: 404,
        user_agent: None,
        sign: None,
        size: None,
        is_fallback: false,
    }))
}

fn alert(seq: u64) -> AlertStatus {
    AlertStatus {
        seq,
        time: at(0),
        feature: "TW-IDN-001".to_owned(),
        severity: "high".to_owned(),
        title: "t".to_owned(),
        key: Vec::new(),
        count: Some(5),
        repeat: false,
        values: Vec::new(),
        values_more: 0,
        note: String::new(),
        asked: None,
        process: None,
    }
}

fn seqs(history: &History) -> Vec<u64> {
    history.alerts.iter().map(|alert| alert.seq).collect()
}

fn reopen(file: &Path) -> History {
    HistoryKeeper::open(file.to_owned()).view().read()
}

#[test]
fn events_are_counted_by_what_they_are_about_in_slices_of_ten_minutes() {
    let mut keeper = HistoryKeeper::default();
    keeper.count(&port(), at(0));
    keeper.count(&request(), at(599));
    keeper.count(&opened(Secret::Camera), at(1));
    keeper.count(&opened(Secret::Microphone), at(1));
    keeper.count(&device(), at(1));
    keeper.count(&opened(Secret::Browser), at(1));
    keeper.count(&changed(Some(Privilege::Setuid)), at(1));
    keeper.count(&changed(None), at(600));

    let first = Activity {
        programs: 2,
        network: 2,
        devices: 3,
        ..empty(at(0))
    };
    let second = Activity {
        files: 1,
        ..empty(at(600))
    };
    assert_eq!(keeper.view().read().activity, [first, second]);
}

#[test]
fn a_clock_that_goes_back_keeps_the_slices_in_order() {
    let mut keeper = HistoryKeeper::default();
    for seconds in [1200, 0, 600, 1200, 5] {
        keeper.count(&port(), at(seconds));
    }
    let activity = keeper.view().read().activity;
    let slices: Vec<_> = activity.iter().map(|s| (s.from, s.network)).collect();
    assert_eq!(slices, [(at(0), 2), (at(600), 1), (at(1200), 2)]);
}

#[test]
fn only_two_days_of_activity_are_kept() {
    let mut keeper = HistoryKeeper::default();
    for slice in 0..300 {
        keeper.count(&port(), at(slice * 600));
    }
    let activity = keeper.view().read().activity;
    assert_eq!(activity.len(), 288);
    assert_eq!(activity[0].from, at(12 * 600));
}

#[test]
fn the_latest_alerts_come_first_and_the_oldest_are_forgotten() {
    let mut keeper = HistoryKeeper::default();
    for seq in 1..=MAX_ALERTS as u64 + 1 {
        keeper.add(alert(seq));
    }
    let history = keeper.view().read();
    assert_eq!(history.alerts[0].seq, 501);
    assert_eq!(history.alerts.len() as u64 + history.alerts_more, 500);
}

#[test]
fn the_fullest_history_fits_in_an_answer() {
    let mut keeper = HistoryKeeper::default();
    let long = ShownValue {
        field: "actor.exe".to_owned(),
        value: tw_schema::alert::Value::Text(tw_schema::RawText::new("\u{1}".repeat(300)).unwrap()),
        cut: true,
    };
    for seq in 0..MAX_ALERTS as u64 {
        keeper.add(AlertStatus {
            values: vec![long.clone(); 3],
            ..alert(seq)
        });
    }
    for slice in 0..288 {
        keeper.count(&port(), at(slice * 600));
    }
    for slice in &mut keeper.kept.lock().activity {
        for topic in [
            Topic::Logins,
            Topic::Programs,
            Topic::Files,
            Topic::Network,
            Topic::Devices,
        ] {
            *topic.count(slice) = u32::MAX;
        }
    }
    let history = keeper.view().read();
    assert!(!history.alerts.is_empty() && history.alerts_more > 0);
    let mut bytes = Vec::new();
    tw_api::write_response(&mut bytes, &Response::History(history)).unwrap();
    assert!(bytes.len() <= MAX_RESPONSE_BYTES + 8);
}

#[test]
fn a_restart_keeps_the_history() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("history.json");
    let mut keeper = HistoryKeeper::open(file.clone());
    keeper.add(alert(1));
    keeper.add(alert(2));
    keeper.count(&port(), at(0));
    keeper.save();

    let history = reopen(&file);
    assert_eq!(seqs(&history), [2, 1]);
    assert_eq!(history, keeper.view().read());
}

#[test]
fn an_alert_reaches_the_disk_soon_and_the_activity_later() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("history.json");
    let mut keeper = HistoryKeeper::open(file.clone());

    keeper.count(&port(), at(0));
    keeper.activity_since = Instant::now().checked_sub(ALERTS_EVERY);
    keeper.save_if_due();
    assert!(!file.exists(), "the activity waits longer");

    keeper.add(alert(1));
    keeper.save_if_due();
    assert!(!file.exists(), "an alert waits a little, others may follow");
    keeper.alerts_since = Instant::now().checked_sub(ALERTS_EVERY);
    keeper.save_if_due();
    assert_eq!(reopen(&file), keeper.view().read());

    std::fs::remove_file(&file).unwrap();
    keeper.save();
    assert!(!file.exists(), "nothing new to write");
}

#[test]
fn a_broken_file_starts_the_history_again() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("history.json");
    std::fs::write(
        &file,
        r#"{"format":"tw.history/9","alerts":[],"activity":[]}"#,
    )
    .unwrap();
    assert_eq!(reopen(&file), History::default());

    let mut keeper = HistoryKeeper::open(file.clone());
    keeper.add(alert(7));
    keeper.save();
    assert_eq!(seqs(&reopen(&file)), [7]);
}

#[test]
fn a_file_turned_to_noise_counts_with_the_files() {
    let mut event = opened(Secret::Browser);
    if let Body::Act {
        target: Target::File(file),
        ..
    } = &mut event.body
    {
        file.secret = None;
        file.scrambled = true;
    }
    assert!(matches!(Topic::of(&event), Some(Topic::Files)));
}
