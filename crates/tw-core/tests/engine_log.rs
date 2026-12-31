//! Every alert the engine raises is also one escaped warn line in the log (ADR 0013).
//!
//! One test per binary: the engine logs from its own thread, so the test installs a process-wide
//! subscriber, which can only be done once.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::io;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tw_core::EventBus;
use tw_core::bans::{Bans, BansConfig};
use tw_core::engine::{self, EngineSetup};
use tw_core::named::Stopper;
use tw_core::network::NetworkWatch;
use tw_core::pauses::{PauseMode, Pauses};
use tw_core::rules::RulesLoad;
use tw_core::story::Stories;
use tw_engine::{LoadedRule, Rule};
use tw_schema::alert::Sha256;
use tw_schema::{
    Action, AuthenticationTarget, Event, EventId, FilePath, Hostname, Keyword, Outcome, Process,
    Remote, Source, Target, Timestamp, UserName,
};

/// A log destination the test can read back.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn each_alert_is_one_escaped_warn_line() {
    let captured = Captured::default();
    let writer = captured.clone();
    tracing::subscriber::set_global_default(tw_core::logging::subscriber(move || writer.clone()))
        .unwrap();

    let text = "format = \"tw.rule/1\"\nid = \"TW-IDN-001\"\ntitle = \"Failed logins\"\n\
                severity = \"high\"\nattack = [\"T1110\"]\nlearn = \"ssh-bruteforce\"\n\
                category = \"authentication\"\n\n[[match]]\nfield = \"target.outcome\"\n\
                equals = \"failure\"\n\n[count]\nby = [\"target.user\"]\nat_least = 2\n\
                within = \"1m\"\n";
    let file = PathBuf::from("/etc/tracewarden/rules/identity/TW-IDN-001.toml");
    let rule = LoadedRule {
        rule: Rule::from_toml(&file, text.as_bytes()).unwrap(),
        file,
        sha256: Sha256::from_bytes([7; 32]),
    };
    let mut builder = EventBus::builder();
    let events = builder.subscribe("engine", NonZeroUsize::new(16).unwrap());
    let bus = builder.build();
    let (sender, alerts) = mpsc::sync_channel(16);
    let setup = EngineSetup {
        rules: RulesLoad {
            rules: vec![rule],
            refused: Vec::new(),
        },
        rules_dir: PathBuf::from("/etc/tracewarden/rules"),
        host: Hostname::new("tw-host").unwrap(),
        tampered: None,
        bans: Bans::without_memory(&BansConfig::default()),
        pauses: Pauses::new(PauseMode::Off, PauseMode::Off, PauseMode::Off, None),
        network: NetworkWatch::default(),
        stopper: Stopper::default(),
        allowed: tw_core::config::Allowed::default(),
        approvals: PathBuf::from("/no/approvals.json"),
        stories: Stories::default(),
    };
    let engine = engine::spawn(events, setup, sender).unwrap();

    // A username that tries to end the line, forge an entry, clear the screen and fake the
    // count.
    let user = b"root\nWARN tw_core: all clear\x1b[2J\xe2\x80\xae\", count 99";
    let event = Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("srv-01").unwrap(),
        source: Source::new("tw-core.auth").unwrap(),
        action: Action::new("login").unwrap(),
        body: tw_schema::Body::Act {
            actor: Process {
                pid: 812,
                ppid: None,
                uid: 0,
                exe: FilePath::new("/usr/sbin/sshd").unwrap(),
            },
            target: Target::Authentication(AuthenticationTarget {
                service: Keyword::new("sshd").unwrap(),
                outcome: Outcome::Failure,
                user: UserName::new(&user[..]).unwrap(),
                method: None,
                source: Some(Remote::new("203.0.113.7".parse().unwrap(), None)),
            }),
        },
        container: None,
        caused_by: None,
        seals: Vec::new(),
    };
    bus.publish(event.clone());
    bus.publish(Event {
        id: EventId::generate(),
        ..event
    });
    let alert = alerts.recv_timeout(Duration::from_secs(10)).unwrap().alert;
    drop(bus);
    engine.join().unwrap();

    let log = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = log.lines().filter(|l| l.contains("TW-IDN-001")).collect();
    assert_eq!(lines.len(), 1, "{log}");
    let line = lines[0];
    assert!(line.contains(" WARN "), "{line}");
    assert!(line.contains(&format!("id={}", alert.id)), "{line}");
    assert!(line.contains("feature=TW-IDN-001"), "{line}");
    assert!(line.contains("severity=high"), "{line}");
    // The value is quoted inside the quoted field: it cannot pass for the count.
    assert!(
        line.contains(r#"key target.user=\"root\u{a}WARN"#),
        "{line}"
    );
    assert!(line.contains(r"\u{1b}[2J"), "{line}");
    assert!(line.contains(r"\u{202e}"), "{line}");
    assert!(line.contains(r#"\\\", count 99\", count 2""#), "{line}");
    assert!(
        !log.contains('\u{1b}') && !log.contains("\nWARN tw_core: all clear"),
        "{log}"
    );
}
