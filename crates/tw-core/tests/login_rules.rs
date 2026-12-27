//! The login rules of `rules/`, from the lines `sshd` and `pam_unix` write to the alert: the parser
//! and the rules must agree on every field.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::path::Path;

use tw_core::auth::Parser;
use tw_engine::{RuleState, Severity, Signal, TreeKind, load_tree};
use tw_schema::{Action, Body, Event, EventId, Hostname, LogRecord, Source, Timestamp};

const SSHD: (&str, u32) = ("/usr/sbin/sshd", 0);
const SUDO: (&str, u32) = ("/usr/bin/sudo", 1000);
const SU: (&str, u32) = ("/usr/bin/su", 1000);

/// Seconds since the epoch of the first record.
const START: u64 = 1_797_000_000;

/// Feeds records, 10 seconds apart, to the parser and then to every rule, and returns what fired,
/// in order.
fn fired(records: &[((&str, u32), &str)]) -> Vec<(String, Severity)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let rules = load_tree(&root, TreeKind::Rules).unwrap();
    let mut states: Vec<RuleState> = rules.into_iter().map(|r| RuleState::new(r.rule)).collect();
    let parser = Parser::default();
    let mut fired = Vec::new();
    for (seconds, ((exe, uid), message)) in (START..).step_by(10).zip(records) {
        let record = serde_json::json!({
            "MESSAGE": message, "_EXE": exe, "_PID": "812", "_UID": uid.to_string(),
            "_TRANSPORT": "syslog", "__REALTIME_TIMESTAMP": format!("{seconds}000000"),
        });
        let now = Timestamp::from_unix_nanos(i128::from(seconds) * 1_000_000_000).unwrap();
        let log = Event {
            id: EventId::generate(),
            time: now,
            host: Hostname::new("srv-01").unwrap(),
            source: Source::new("tw-sensor.journald").unwrap(),
            action: Action::new("record").unwrap(),
            body: Body::Log(LogRecord::truncating(record.to_string())),
            container: None,
            caused_by: None,
            seals: Vec::new(),
        };
        for event in std::iter::once(log.clone()).chain(parser.parse(&log)) {
            for state in &mut states {
                for signal in state.observe(&event, now) {
                    if let Signal::Fired(firing) = signal {
                        fired.push((firing.rule.to_string(), firing.severity));
                    }
                }
            }
        }
    }
    fired
}

fn alert(id: &str, severity: Severity) -> (String, Severity) {
    (id.to_owned(), severity)
}

#[test]
fn a_guessed_ssh_password_raises_the_brute_force_then_the_login() {
    let failed = "Failed password for root from 203.0.113.7 port 51234 ssh2";
    let accepted = "Accepted password for root from 203.0.113.7 port 51240 ssh2";
    let mut records = vec![(SSHD, failed); 5];
    records.push((SSHD, accepted));
    assert_eq!(
        fired(&records),
        [
            alert("TW-IDN-001", Severity::Medium),
            alert("TW-IDN-002", Severity::Critical),
            alert("TW-IDN-013", Severity::Medium),
        ]
    );
}

#[test]
fn a_username_that_looks_like_an_address_does_not_split_the_count() {
    let names = ["a", "b", "c", "d", "e"].map(|letter| {
        format!(
            "Failed password for invalid user {letter} from 6.6.6.6 port 1 ssh2 from 203.0.113.7 \
             port 51234 ssh2"
        )
    });
    let records: Vec<_> = names.iter().map(|name| (SSHD, name.as_str())).collect();
    assert_eq!(fired(&records), [alert("TW-IDN-001", Severity::Medium)]);
}

#[test]
fn an_ssh_agent_full_of_keys_raises_nothing() {
    let refused = "Failed publickey for alice from 192.0.2.4 port 40000 ssh2: \
                   ED25519 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let accepted = "Accepted publickey for alice from 192.0.2.4 port 40000 ssh2: \
                    ED25519 SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    let mut records = vec![(SSHD, refused); 9];
    records.push((SSHD, accepted));
    assert_eq!(fired(&records), []);
}

#[test]
fn guessing_with_sudo_then_su_is_one_person() {
    let sudo = "pam_unix(sudo:auth): authentication failure; logname= uid=1000 euid=0 \
                tty=/dev/pts/0 ruser=alice rhost=  user=alice";
    let su = "pam_unix(su:auth): authentication failure; logname= uid=1000 euid=0 \
              tty=/dev/pts/0 ruser=alice rhost=  user=root";
    let records = [(SUDO, sudo), (SUDO, sudo), (SU, su)];
    assert_eq!(fired(&records), [alert("TW-IDN-012", Severity::Medium)]);
    assert_eq!(fired(&records[..2]), []);
}
