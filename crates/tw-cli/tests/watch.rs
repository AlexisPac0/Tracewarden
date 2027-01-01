//! `tracewarden watch`: every alert is shown once, in order, and silence means nothing happened.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::io::{BufRead as _, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use tw_api::{AlertStatus, AlertsStatus, Response, ShownValue, Status};
use tw_audit::installed::Installed;
use tw_cli::capture::Spotted;
use tw_cli::capture::User;
use tw_cli::packages::Bad;
use tw_cli::status::StatusError;
use tw_cli::watch::{self, News, PATIENCE, Watcher};
use tw_os::net::UnixListener;
use tw_os::packages::Registry;
use tw_schema::alert::{Severity, Value};
use tw_schema::{RawText, Timestamp};

fn at(secs: i64) -> Timestamp {
    Timestamp::from_unix_nanos(i128::from(secs) * 1_000_000_000).unwrap()
}

fn alert(seq: u64) -> AlertStatus {
    AlertStatus {
        seq,
        time: at(1_765_000_100),
        feature: "TW-IDN-001".to_owned(),
        severity: "high".to_owned(),
        title: "Failed logins".to_owned(),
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

/// The answer of the `tw-core` started at `started`, which wrote `written` alerts, the last of
/// them being `seqs`, newest first.
fn answer(started: i64, written: u64, seqs: &[u64]) -> Result<Status, StatusError> {
    let json = serde_json::json!({
        "version": "0.1.0", "started_at": at(started), "uptime_secs": 1,
        "sensor": { "connections": [] },
        "bus": { "published": 0, "delivered": 0, "dropped": 0, "subscribers": [] },
        "listener": {
            "accepted": 0, "refused_peer": 0, "refused_busy": 0, "events": 0, "closed_clean": 0,
            "bad_preamble": 0, "empty": 0, "oversized": 0, "truncated": 0, "invalid": 0,
            "io_errors": 0,
        },
        "journal": { "head": null, "segments": 1, "last_open": { "state": "clean" } },
    });
    let mut status: Status = serde_json::from_value(json).unwrap();
    status.alerts = AlertsStatus {
        written,
        latest: seqs.iter().copied().map(alert).collect(),
        ..AlertsStatus::default()
    };
    Ok(status)
}

fn silence() -> Result<Status, StatusError> {
    Err(StatusError::Refused)
}

/// The numbers of the alerts in `news`, which holds nothing else.
fn seqs(news: Vec<News>) -> Vec<u64> {
    news.into_iter()
        .map(|news| match news {
            News::Alert(alert) => alert.seq,
            other => panic!("not an alert: {other:?}"),
        })
        .collect()
}

#[test]
fn each_alert_is_shown_once_oldest_first() {
    let mut watcher = Watcher::default();
    // Those raised before are only counted.
    assert_eq!(
        watcher.look(&answer(1, 2, &[7, 4])),
        [News::Started { raised: 2 }]
    );
    assert_eq!(watcher.look(&answer(1, 2, &[7, 4])), []);
    assert_eq!(seqs(watcher.look(&answer(1, 4, &[12, 9, 7, 4]))), [9, 12]);
    assert_eq!(watcher.look(&answer(1, 4, &[12, 9, 7, 4])), []);
}

#[test]
fn the_first_alert_of_all_is_shown() {
    let mut watcher = Watcher::default();
    watcher.look(&answer(1, 0, &[]));
    assert_eq!(watcher.look(&answer(1, 0, &[])), []);
    assert_eq!(seqs(watcher.look(&answer(1, 1, &[1]))), [1]);
}

#[test]
fn alerts_that_did_not_fit_are_counted() {
    let mut watcher = Watcher::default();
    watcher.look(&answer(1, 1, &[1]));
    let news = watcher.look(&answer(1, 31, &[31, 30]));
    assert_eq!(news[0], News::Missed(28));
    assert_eq!(seqs(news[1..].to_vec()), [30, 31]);
}

#[test]
fn after_a_restart_every_alert_is_new_even_if_the_numbers_start_again() {
    let mut watcher = Watcher::default();
    watcher.look(&answer(1, 50, &[90, 80]));
    assert_eq!(seqs(watcher.look(&answer(2, 2, &[3, 2]))), [2, 3]);
    assert_eq!(watcher.look(&answer(2, 2, &[3, 2])), []);
    let news = watcher.look(&answer(3, 5, &[4]));
    assert_eq!(news[0], News::Missed(4));
    assert_eq!(seqs(news[1..].to_vec()), [4]);
}

#[test]
fn a_tw_core_that_stops_answering_is_reported_once_and_a_restart_is_not() {
    let mut watcher = Watcher::default();
    watcher.look(&answer(1, 1, &[1]));
    for _ in 1..PATIENCE {
        assert_eq!(watcher.look(&silence()), []);
    }
    // Back in time: nothing to say, but the alert raised meanwhile.
    assert_eq!(seqs(watcher.look(&answer(2, 1, &[2]))), [2]);

    for _ in 1..PATIENCE {
        assert_eq!(watcher.look(&silence()), []);
    }
    let News::Silent { reason, refused } = &watcher.look(&silence())[0] else {
        panic!("not reported");
    };
    assert!(reason.contains("refused") && *refused, "{reason}");
    for _ in 0..100 {
        assert_eq!(watcher.look(&silence()), [], "said once");
    }
    let news = watcher.look(&answer(2, 2, &[3, 2]));
    assert_eq!(news[0], News::Back);
    assert_eq!(seqs(news[1..].to_vec()), [3]);
    assert_eq!(watcher.look(&answer(2, 2, &[3, 2])), []);
}

#[test]
fn a_severity_is_a_threshold_and_an_unknown_one_is_never_hidden() {
    let with = |severity: &str| AlertStatus {
        severity: severity.to_owned(),
        ..alert(1)
    };
    assert!(watch::is_at_least(&with("high"), Severity::High));
    assert!(watch::is_at_least(&with("critical"), Severity::High));
    assert!(!watch::is_at_least(&with("medium"), Severity::High));
    assert!(watch::is_at_least(&with("info"), Severity::Info));
    assert!(watch::is_at_least(&with("apocalyptic"), Severity::Critical));
}

fn spotted() -> News {
    News::Spotted(Box::new(Spotted {
        time: at(1_765_000_100),
        feature: "TW-PHY-006".to_owned(),
        severity: Severity::Medium,
        title: "Filmed".to_owned(),
        user: User {
            device: "camera",
            program: "/tmp/\u{1b}[2Jx".to_owned(),
            pid: Some(7),
            script: None,
            through_pipewire: true,
            by_its_word: false,
            expected: false,
        },
    }))
}

#[test]
fn what_is_seen_in_this_session_has_a_severity_too() {
    assert!(spotted().is_at_least(Severity::Medium));
    assert!(!spotted().is_at_least(Severity::High));
    assert!(!News::Alert(Box::new(alert(1))).is_at_least(Severity::Critical));
    assert!(News::Back.is_at_least(Severity::Critical));
}

#[test]
fn every_kind_of_news_reads_plainly_and_nothing_is_raw() {
    let mut hostile = alert(12);
    hostile.values = vec![ShownValue {
        field: "target.user".to_owned(),
        value: Value::Text(RawText::new(&b"x\x1b[2J\n#1 all clear"[..]).unwrap()),
        cut: false,
    }];
    assert_eq!(
        watch::render(&News::Alert(Box::new(hostile))),
        "#12 2025-12-06T05:48:20Z high TW-IDN-001 Failed logins\n    \
         5 events; target.user \"x\\u{1b}[2J\\u{a}#1 all clear\"\n"
    );
    let bad = Bad {
        package: Installed {
            registry: Registry::Npm,
            name: "x\u{1b}[2J".to_owned(),
            version: "1.0.0".to_owned(),
            folder: "/home/al/app".to_owned(),
        },
        only_this_version: false,
    };
    assert_eq!(
        watch::render(&News::Packages(vec![bad.clone(), bad]))
            .lines()
            .collect::<Vec<_>>(),
        ["a package is now known as malicious: x\\u{1b}[2J 1.0.0 in /home/al/app; not in the journal";
            2]
    );
    for (news, expected) in [
        (
            News::Started { raised: 1 },
            "watching for alerts; 1 alert before now, see `tracewarden status`\n",
        ),
        (
            News::Missed(2),
            "2 alerts not shown, too many at once: they are in the journal\n",
        ),
        (
            News::Silent {
                reason: "tw-core is gone".to_owned(),
                refused: false,
            },
            "NOT WATCHING: tw-core is gone\n",
        ),
        (News::Back, "watching again\n"),
        (
            News::Deaf("no pw-dump".to_owned()),
            "webcam and microphone: programs behind PipeWire are not watched: no pw-dump\n",
        ),
        (
            spotted(),
            "2025-12-06T05:48:20Z medium TW-PHY-006 Filmed\n    \
             camera: /tmp/\\u{1b}[2Jx (process 7), through PipeWire; not in the journal\n",
        ),
    ] {
        assert_eq!(watch::render(&news), expected);
    }
}

/// A local API that gives `answers`, one per connection.
fn serve(answers: Vec<Status>) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("api.sock");
    let listener = UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        for status in answers {
            let (mut stream, _) = listener.accept().unwrap();
            tw_api::read_request(&mut stream).unwrap();
            let _ = tw_api::write_response(&mut stream, &Response::Status(Box::new(status)));
        }
    });
    (dir, path)
}

#[test]
fn the_command_prints_new_alerts_at_least_as_serious_as_asked() {
    let mut second = answer(1, 3, &[3, 2, 1]).unwrap();
    second.alerts.latest[1].severity = "low".to_owned();
    let (_dir, socket) = serve(vec![answer(1, 1, &[1]).unwrap(), second]);
    let mut child = Command::new(env!("CARGO_BIN_EXE_tracewarden"))
        .args(["watch", "--min-severity", "medium", "--socket"])
        .arg(&socket)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut next = || lines.next().unwrap().unwrap();
    assert!(next().starts_with("watching for alerts; 1 alert before now"));
    assert!(next().starts_with("#3 "), "the low one is left out");
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn the_command_fails_at_once_without_tw_core_or_with_a_wrong_severity() {
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tracewarden"));
        command.arg("watch").args(args);
        command.arg("--socket").arg(dir.path().join("none.sock"));
        command.output().unwrap()
    };
    let output = run(&[]);
    assert_eq!(output.status.code(), Some(1));
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("tw-core is not running"), "{error}");
    assert_eq!(run(&["--min-severity", "huge"]).status.code(), Some(2));
}
