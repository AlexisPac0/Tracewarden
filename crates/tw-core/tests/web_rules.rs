//! The web rules of `rules/`, from the lines nginx writes to the alert: the reader and the rules must
//! agree on every field.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::path::Path;

use tw_core::web::Parser;
use tw_engine::{RuleState, Severity, Signal, TreeKind, load_tree};
use tw_schema::{Action, Body, Event, EventId, FilePath, Hostname, LogRecord, Source, Timestamp};

/// Feeds requests, one a second from one address, to the reader and then to every rule, and returns
/// what fired, in order.
fn fired(requests: &[(&str, u16, u32)]) -> Vec<(String, Severity)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let rules = load_tree(&root, TreeKind::Rules).unwrap();
    let mut states: Vec<RuleState> = rules.into_iter().map(|r| RuleState::new(r.rule)).collect();
    let lines: String = requests
        .iter()
        .enumerate()
        .map(|(n, (request, status, size))| {
            format!(
                "203.0.113.7 - - [23/Dec/2026:09:{:02}:{:02} +0100] \"{request} HTTP/1.1\" {status} {size} \
                 \"-\" \"Mozilla/5.0\"\n",
                n / 60,
                n % 60
            )
        })
        .collect();
    let block = Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("srv-01").unwrap(),
        source: Source::new("logs.web").unwrap(),
        action: Action::new("lines").unwrap(),
        body: Body::Log(
            LogRecord::truncating(lines)
                .read_from(FilePath::new("/var/log/nginx/access.log").unwrap()),
        ),
        container: None,
        caused_by: None,
        seals: Vec::new(),
    };
    let mut fired = Vec::new();
    for event in Parser::default().parse(&block).unwrap() {
        for state in &mut states {
            for signal in state.observe(&event, event.time) {
                if let Signal::Fired(firing) = signal {
                    fired.push((firing.rule.to_string(), firing.severity));
                }
            }
        }
    }
    fired
}

fn alerts(expected: &[(&str, Severity)]) -> Vec<(String, Severity)> {
    let owned = |(id, severity): &(&str, Severity)| ((*id).to_owned(), *severity);
    expected.iter().map(owned).collect()
}

#[test]
fn a_scan_that_finds_nothing_is_one_quiet_alert() {
    let scan = [
        ("GET /", 200, 1500),
        ("GET /.env", 404, 153),
        ("GET /.git/HEAD", 404, 153),
        ("GET /?s=${jndi:ldap://x}", 200, 1500),
        ("GET /wp-content/uploads/x.php", 404, 153),
        ("GET /cgi-bin/%2e%2e/%2e%2e/bin/sh", 400, 157),
        ("GET /backup.sql", 403, 153),
    ];
    assert_eq!(fired(&scan), alerts(&[("TW-SVC-001", Severity::Low)]));
}

#[test]
fn a_file_that_was_there_is_an_alert_at_once() {
    assert_eq!(
        fired(&[("GET /", 200, 1500), ("GET /.env", 200, 412)]),
        alerts(&[("TW-SVC-009", Severity::High)])
    );
    assert_eq!(
        fired(&[("GET /", 200, 1500), ("POST /uploads/a.php", 200, 54)]),
        alerts(&[("TW-SVC-010", Severity::High)])
    );
}

#[test]
fn a_site_that_answers_anything_serves_no_secret() {
    let scan = [
        ("GET /", 200, 1500),
        ("GET /.env", 200, 1500),
        ("GET /.git/config", 200, 1500),
        ("GET /c99.php", 200, 1500),
    ];
    assert_eq!(fired(&scan), []);
}

#[test]
fn an_ordinary_visit_is_no_alert() {
    let mut visit = vec![("GET /favicon.ico", 404, 153); 10];
    visit.extend([("GET /", 200, 1500), ("GET /old-page", 404, 153)]);
    visit.extend([("POST /wp-login.php", 200, 7421); 3]);
    visit.push(("POST /wp-login.php", 302, 0));
    visit.extend(vec![("GET /wp-admin/", 200, 52_000); 50]);
    assert_eq!(fired(&visit), []);
}

#[test]
fn guessing_a_password_is_an_alert() {
    assert_eq!(
        fired(&[("POST /wp-login.php", 200, 7421); 12]),
        alerts(&[("TW-SVC-011", Severity::Medium)])
    );
}

#[test]
fn trying_names_is_an_alert() {
    let paths: Vec<String> = (0..40).map(|n| format!("GET /name{n}")).collect();
    let requests: Vec<_> = paths.iter().map(|path| (path.as_str(), 404, 153)).collect();
    assert_eq!(fired(&requests), alerts(&[("TW-SVC-002", Severity::Low)]));
}
