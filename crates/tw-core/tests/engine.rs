//! The engine thread (ADR 0013): every event goes through every rule, firings become alerts in
//! format `tw.alert/1`, and refused rule files, dropped keys and missed events each raise their
//! TW-SELF alert. The engine reads the time from a clock the tests move by hand.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use tw_core::EventBus;
use tw_core::bans::{Bans, BansConfig, Mode};
use tw_core::bus::Bus;
use tw_core::engine::{self, EngineHandle, EngineSetup};
use tw_core::history::HistoryKeeper;
use tw_core::journal::{self, Entry, Journal, JournalConfig};
use tw_core::named::Stopper;
use tw_core::network::NetworkWatch;
use tw_core::pauses::{PauseMode, Pauses};
use tw_core::rules::{RefusedFile, RulesLoad};
use tw_core::storage;
use tw_core::story::Stories;
use tw_engine::profile::{self, Profile};
use tw_engine::{LoadedRule, MAX_COLLECTED, MAX_KEYS, Rule};
use tw_schema::alert::{
    Alert, Body, EventsDropped, JournalRestarted, Severity, Sha256, Suppressed, Suppression, Value,
};
use tw_schema::approval::{Approval, Approvals, Approved, Right, Seal};
use tw_schema::{
    Action, AuthenticationTarget, Event, EventId, FilePath, Hostname, Keyword, Outcome, Process,
    Remote, Source, Target, Timestamp, UserName,
};

const DIR: &str = "/etc/tracewarden/rules";

/// A rule on failed logins, with `extra` appended (a `[count]` table, for example).
fn loaded(id: &str, severity: &str, extra: &str) -> LoadedRule {
    loaded_on("failure", id, severity, extra)
}

/// A rule on successful logins: its alert tells a test that the engine is done with every
/// event published before.
fn marker() -> LoadedRule {
    loaded_on("success", "TW-IDN-200", "info", "")
}

fn loaded_on(outcome: &str, id: &str, severity: &str, extra: &str) -> LoadedRule {
    let text = format!(
        "format = \"tw.rule/1\"\nid = \"{id}\"\ntitle = \"Failed logins\"\n\
         severity = \"{severity}\"\nattack = [\"T1110\"]\nlearn = \"ssh-bruteforce\"\n\
         category = \"authentication\"\n\n[[match]]\nfield = \"target.outcome\"\n\
         equals = \"{outcome}\"\n\n{extra}\n"
    );
    let file = PathBuf::from(format!("{DIR}/identity/{id}.toml"));
    LoadedRule {
        rule: Rule::from_toml(&file, text.as_bytes()).unwrap(),
        file,
        sha256: Sha256::from_bytes([7; 32]),
    }
}

/// A clock that stands still until a test moves it; clones share it.
#[derive(Clone)]
struct FakeClock {
    wall: Timestamp,
    mono: Instant,
    elapsed_nanos: Arc<AtomicU64>,
}

impl FakeClock {
    fn new() -> Self {
        Self {
            wall: Timestamp::now(),
            mono: Instant::now(),
            elapsed_nanos: Arc::default(),
        }
    }

    fn elapsed(&self) -> Duration {
        Duration::from_nanos(self.elapsed_nanos.load(Ordering::SeqCst))
    }

    fn advance(&self, by: Duration) {
        let by = u64::try_from(by.as_nanos()).unwrap();
        self.elapsed_nanos.fetch_add(by, Ordering::SeqCst);
    }
}

impl engine::Clock for FakeClock {
    fn wall(&self) -> Timestamp {
        let elapsed = i128::try_from(self.elapsed().as_nanos()).unwrap();
        Timestamp::from_unix_nanos(self.wall.as_unix_nanos() + elapsed).unwrap()
    }

    fn monotonic(&self) -> Instant {
        self.mono + self.elapsed()
    }
}

fn failure(user: &[u8], ip: &str) -> Event {
    failure_at(user, ip, Timestamp::now())
}

fn failure_at(user: &[u8], ip: &str, time: Timestamp) -> Event {
    login(Outcome::Failure, user, ip, time)
}

fn login(outcome: Outcome, user: &[u8], ip: &str, time: Timestamp) -> Event {
    Event {
        id: EventId::generate(),
        time,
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
                outcome,
                user: UserName::new(user).unwrap(),
                method: None,
                source: Some(Remote::new(ip.parse().unwrap(), Some(51234))),
            }),
        },
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

/// An engine thread over `rules`, with a bus queue of `queue` events.
struct Running {
    bus: Bus<Event>,
    engine: EngineHandle,
    alerts: Receiver<engine::Raised>,
    clock: FakeClock,
}

/// Off, unless a test is about them: their alerts would come between those of the rules.
fn bans(mode: Mode) -> Bans {
    let mut config = BansConfig::default();
    config.mode = mode;
    Bans::without_memory(&config)
}

fn setup(rules: Vec<LoadedRule>, refused: Vec<RefusedFile>) -> EngineSetup {
    EngineSetup {
        rules: RulesLoad { rules, refused },
        rules_dir: PathBuf::from(DIR),
        host: Hostname::new("tw-host").unwrap(),
        tampered: None,
        bans: bans(Mode::Off),
        pauses: Pauses::new(PauseMode::Off, PauseMode::Off, PauseMode::Off, None),
        network: NetworkWatch::default(),
        stopper: Stopper::default(),
        allowed: tw_core::config::Allowed::default(),
        approvals: PathBuf::from("/no/approvals.json"),
        stories: Stories::default(),
    }
}

fn start(rules: Vec<LoadedRule>, refused: Vec<RefusedFile>, queue: usize) -> Running {
    start_with(setup(rules, refused), queue)
}

fn start_with(setup: EngineSetup, queue: usize) -> Running {
    let mut builder = EventBus::builder();
    let events = builder.subscribe("engine", NonZeroUsize::new(queue).unwrap());
    let bus = builder.build();
    let (sender, alerts) = mpsc::sync_channel(8192);
    let clock = FakeClock::new();
    let engine = engine::spawn_with_clock(events, setup, sender, clock.clone()).unwrap();
    Running {
        bus,
        engine,
        alerts,
        clock,
    }
}

impl Running {
    /// Publishes `count` failed logins, waits until the engine is done with them, and returns
    /// the alerts they raised, without the marker's.
    fn fail(&self, count: usize) -> Vec<Alert> {
        let now = engine::Clock::wall(&self.clock);
        for _ in 0..count {
            self.bus.publish(failure_at(b"root", "203.0.113.7", now));
        }
        self.settle()
    }

    /// Waits until the engine is done with every event so far; returns the alerts raised.
    fn settle(&self) -> Vec<Alert> {
        let now = engine::Clock::wall(&self.clock);
        let done = login(Outcome::Success, b"root", "203.0.113.7", now);
        self.bus.publish(done);
        let mut raised = Vec::new();
        loop {
            let alert = next(&self.alerts);
            if alert.feature.as_str() == "TW-IDN-200" {
                return raised;
            }
            raised.push(alert);
        }
    }

    /// Closes the bus, waits for the engine to stop, and returns every alert it raised.
    fn finish(self) -> (Vec<Alert>, engine::EngineReport) {
        drop(self.bus);
        let report = self.engine.join().unwrap();
        (
            self.alerts.try_iter().map(|raised| raised.alert).collect(),
            report,
        )
    }
}

fn next(alerts: &Receiver<engine::Raised>) -> Alert {
    next_raised(alerts).alert
}

fn next_raised(alerts: &Receiver<engine::Raised>) -> engine::Raised {
    alerts
        .recv_timeout(Duration::from_secs(10))
        .expect("no alert")
}

#[test]
fn a_firing_becomes_a_detection_alert() {
    let running = start(vec![loaded("TW-IDN-001", "low", "")], Vec::new(), 64);
    let event = failure(b"root", "203.0.113.7");
    running.bus.publish(event.clone());
    let alert = next(&running.alerts);
    assert_eq!(alert.feature.as_str(), "TW-IDN-001");
    assert_eq!(alert.severity, Severity::Low);
    assert_eq!(alert.title, "Failed logins");
    assert_eq!(alert.host.as_ref(), "tw-host");
    assert_eq!(alert.time, engine::Clock::wall(&running.clock));
    let rule = alert.rule.as_ref().unwrap();
    assert_eq!(rule.file.as_bytes(), b"identity/TW-IDN-001.toml");
    assert_eq!(rule.sha256, Sha256::from_bytes([7; 32]));
    assert_eq!(alert.suppressed, None);
    let Body::Detection(detection) = &alert.body else {
        panic!("not a detection: {alert:?}");
    };
    assert_eq!(
        (detection.trigger, &detection.events[..]),
        (event.id, &[event.id][..])
    );
    assert_eq!(detection.count, 1);
    // It is a valid tw.alert/1 alert.
    let json = alert.to_json().unwrap();
    assert_eq!(Alert::from_json(json.as_bytes()).unwrap(), alert);
    let (rest, report) = running.finish();
    assert!(rest.is_empty());
    assert_eq!((report.events, report.alerts), (1, 1));
}

#[test]
fn an_alert_says_when_its_severity_is_not_the_one_of_the_file() {
    let mut rules = vec![
        loaded("TW-IDN-101", "medium", ""),
        loaded("TW-IDN-102", "high", ""),
    ];
    let own = toml::from_str("TW-IDN-101 = \"low\"").unwrap();
    profile::apply(&mut rules, &Profile::default(), &own);
    let running = start(rules, Vec::new(), 16);
    running.bus.publish(failure(b"root", "203.0.113.7"));
    let mut severities = Vec::new();
    for _ in 0..2 {
        let alert = next(&running.alerts);
        severities.push((alert.severity, alert.rule.unwrap().severity));
    }
    assert_eq!(
        severities,
        [
            (Severity::Low, Some(Severity::Medium)),
            (Severity::High, None)
        ]
    );
}

#[test]
fn a_windowed_rule_reports_its_key_and_collected_values() {
    let count = "[count]\nby = [\"target.source_ip\"]\nat_least = 3\nwithin = \"2m\"\n\
                 collect = [\"target.user\"]";
    let running = start(vec![loaded("TW-IDN-001", "high", count)], Vec::new(), 64);
    for user in [&b"root"[..], b"admin", b"\xff\x1b[2J"] {
        running.bus.publish(failure(user, "203.0.113.7"));
    }
    let alert = next(&running.alerts);
    let Body::Detection(detection) = &alert.body else {
        panic!("not a detection");
    };
    assert_eq!(detection.key.len(), 1);
    assert_eq!(detection.key[0].field, "target.source_ip");
    assert_eq!(
        detection.key[0].value,
        Value::Ip("203.0.113.7".parse().unwrap())
    );
    let users: Vec<&Value> = detection.collected[0]
        .values
        .iter()
        .map(|v| &v.value)
        .collect();
    let text = |bytes: &[u8]| Value::Text(tw_schema::RawText::new(bytes).unwrap());
    assert_eq!(
        users,
        [&text(b"root"), &text(b"admin"), &text(b"\xff\x1b[2J")]
    );
    assert_eq!(detection.count, 3);
    running.finish();
}

#[test]
fn refused_rule_files_raise_tw_self_009_at_start() {
    let refused: Vec<RefusedFile> = (0..40)
        .map(|n| RefusedFile {
            file: PathBuf::from(format!("{DIR}/identity/TW-IDN-{n:03}.toml")),
            reason: format!("writable by group or others ({n})"),
        })
        .chain([RefusedFile {
            file: PathBuf::from("/etc"),
            reason: "x".repeat(5000),
        }])
        .collect();
    let running = start(vec![loaded("TW-IDN-100", "low", "")], refused, 64);
    let alert = next(&running.alerts);
    assert_eq!(alert.feature.as_str(), "TW-SELF-009");
    let Body::RulesRefused(body) = &alert.body else {
        panic!("not rules_refused: {alert:?}");
    };
    assert_eq!((body.loaded, body.refused.len(), body.more), (1, 32, 9));
    assert_eq!(body.refused[0].file.as_bytes(), b"identity/TW-IDN-000.toml");
    assert_eq!(body.refused[0].reason, "writable by group or others (0)");
    alert.to_json().unwrap();
    running.finish();

    // A path outside the tree, and the rules folder itself, are named in full; a long reason
    // is cut.
    let refused = vec![
        RefusedFile {
            file: PathBuf::from("/etc"),
            reason: "é".repeat(3000),
        },
        RefusedFile {
            file: PathBuf::from(DIR),
            reason: "does not exist".to_owned(),
        },
        RefusedFile {
            file: PathBuf::from(format!("{DIR}/x.toml")),
            reason: String::new(),
        },
    ];
    let running = start(Vec::new(), refused, 64);
    let alert = next(&running.alerts);
    let Body::RulesRefused(body) = &alert.body else {
        panic!("not rules_refused");
    };
    assert_eq!(
        (body.loaded, body.refused[0].file.as_bytes()),
        (0, &b"/etc"[..])
    );
    assert!(body.refused[0].reason.len() <= 1024);
    assert_eq!(body.refused[1].file.as_bytes(), DIR.as_bytes());
    // A reason is never empty.
    assert_eq!(body.refused[2].reason, "unknown");
    alert.to_json().unwrap();
    running.finish();
}

#[test]
fn no_alert_at_start_when_every_file_loaded() {
    let running = start(vec![loaded("TW-IDN-001", "low", "")], Vec::new(), 64);
    let (alerts, _) = running.finish();
    assert!(alerts.is_empty(), "{alerts:?}");
}

#[test]
fn a_rule_file_outside_the_rules_folder_keeps_its_full_name() {
    let mut rule = loaded("TW-IDN-001", "low", "");
    rule.file = Path::new("/elsewhere/TW-IDN-001.toml").to_path_buf();
    let running = start(vec![rule], Vec::new(), 64);
    running.bus.publish(failure(b"root", "203.0.113.7"));
    let alert = next(&running.alerts);
    assert_eq!(
        alert.rule.unwrap().file.as_bytes(),
        b"/elsewhere/TW-IDN-001.toml"
    );
    running.finish();
}

fn engine_drops(bus: &Bus<Event>) -> u64 {
    let stats = bus.subscriber_stats();
    stats.iter().find(|s| s.name == "engine").unwrap().dropped
}

#[test]
fn events_the_engine_missed_raise_tw_self_008_at_most_once_an_hour() {
    // A queue of 1, filled before the engine reads it: 9 of 10 events are dropped.
    let mut builder = EventBus::builder();
    let events = builder.subscribe("engine", NonZeroUsize::new(1).unwrap());
    let bus = builder.build();
    for _ in 0..10 {
        bus.publish(failure(b"root", "203.0.113.7"));
    }
    let (sender, alerts) = mpsc::sync_channel(64);
    let clock = FakeClock::new();
    let setup = setup(Vec::new(), Vec::new());
    let engine = engine::spawn_with_clock(events, setup, sender, clock.clone()).unwrap();
    let alert = next(&alerts);
    assert_eq!(alert.feature.as_str(), "TW-SELF-008");
    assert_eq!(
        (alert.rule, alert.time),
        (None, engine::Clock::wall(&clock))
    );
    let expected = EventsDropped {
        dropped: 9,
        dropped_total: 9,
    };
    assert_eq!(alert.body, Body::EventsDropped(expected));

    // More drops: reported an hour after the first report, not before.
    for _ in 0..1000 {
        bus.publish(failure(b"root", "203.0.113.7"));
    }
    let total = engine_drops(&bus);
    assert!(
        total > 9,
        "the engine kept up with 1000 events in a queue of 1"
    );
    clock.advance(Duration::from_secs(3599));
    assert!(alerts.recv_timeout(Duration::from_millis(1500)).is_err());
    clock.advance(Duration::from_secs(1));
    let alert = next(&alerts);
    let expected = EventsDropped {
        dropped: total - 9,
        dropped_total: total,
    };
    assert_eq!(alert.body, Body::EventsDropped(expected));
    drop(bus);
    assert_eq!(engine.join().unwrap().alerts, 2);
}

#[test]
fn a_rule_that_drops_keys_raises_tw_self_008() {
    let count = "[count]\nby = [\"target.source_ip\"]\nat_least = 5\nwithin = \"2m\"";
    let running = start(
        vec![loaded("TW-IDN-001", "high", count)],
        Vec::new(),
        2 * MAX_KEYS,
    );
    let now = engine::Clock::wall(&running.clock);
    for n in 0..=MAX_KEYS {
        let ip = format!("10.{}.{}.{}", n >> 16, (n >> 8) & 255, n & 255);
        running.bus.publish(failure_at(b"root", &ip, now));
    }
    let alert = next(&running.alerts);
    assert_eq!((alert.feature.as_str(), alert.time), ("TW-SELF-008", now));
    let Body::StateFull(body) = &alert.body else {
        panic!("not state_full: {alert:?}");
    };
    assert_eq!(body.rule.as_str(), "TW-IDN-001");
    assert_eq!(body.rule_sha256, Sha256::from_bytes([7; 32]));
    assert_eq!((body.dropped, body.evicted_total), (1, 1));

    // An hour later, one more key: the report counts the keys dropped since the last one, and
    // the total all of them.
    running.clock.advance(Duration::from_secs(3600));
    let now = engine::Clock::wall(&running.clock);
    running.bus.publish(failure_at(b"root", "192.0.2.1", now));
    let alert = next(&running.alerts);
    let Body::StateFull(body) = &alert.body else {
        panic!("not state_full: {alert:?}");
    };
    assert_eq!((body.dropped, body.evicted_total), (1, 2));
    running.finish();
}

#[test]
fn collected_values_past_the_cap_are_counted() {
    let count = format!(
        "[count]\nby = [\"target.source_ip\"]\nat_least = {}\nwithin = \"2m\"\n\
         collect = [\"target.user\"]",
        MAX_COLLECTED + 2
    );
    let running = start(vec![loaded("TW-IDN-001", "high", &count)], Vec::new(), 64);
    for n in 0..MAX_COLLECTED + 2 {
        running
            .bus
            .publish(failure(format!("user{n}").as_bytes(), "203.0.113.7"));
    }
    let alert = next(&running.alerts);
    let Body::Detection(detection) = &alert.body else {
        panic!("not a detection");
    };
    let collected = &detection.collected[0];
    assert_eq!(
        (collected.values.len(), collected.others),
        (MAX_COLLECTED, 2)
    );
    running.finish();
}

#[test]
fn alerts_storage_no_longer_takes_are_counted() {
    let mut builder = EventBus::builder();
    let events = builder.subscribe("engine", NonZeroUsize::new(4).unwrap());
    let bus = builder.build();
    let (sender, receiver) = mpsc::sync_channel(4);
    drop(receiver);
    let refused = vec![RefusedFile {
        file: PathBuf::from(DIR),
        reason: "does not exist".to_owned(),
    }];
    let setup = setup(Vec::new(), refused);
    let engine = engine::spawn(events, setup, sender).unwrap();
    drop(bus);
    let report = engine.join().unwrap();
    assert_eq!((report.alerts, report.not_handed_over), (1, 1));
}

/// The suppression an alert reports.
fn suppression(alert: &Alert) -> Suppression {
    let Body::Suppression(body) = &alert.body else {
        panic!("not a suppression: {alert:?}");
    };
    body.clone()
}

#[test]
fn a_flood_raises_20_alerts_and_its_count_when_the_engine_stops() {
    let rules = vec![loaded("TW-IDN-001", "low", ""), marker()];
    let running = start(rules, Vec::new(), 2048);
    let start = engine::Clock::wall(&running.clock);
    let raised = running.fail(1000);
    assert_eq!(raised.len(), 20);
    assert!(raised.iter().all(|alert| alert.suppressed.is_none()));

    let (rest, report) = running.finish();
    assert_eq!(rest.len(), 1, "{rest:?}");
    let alert = &rest[0];
    assert_eq!(
        (alert.feature.as_str(), alert.severity, &alert.title[..]),
        ("TW-IDN-001", Severity::Low, "Failed logins")
    );
    let rule = alert.rule.as_ref().unwrap();
    assert_eq!(rule.file.as_bytes(), b"identity/TW-IDN-001.toml");
    let expected = Suppression {
        count: 980,
        first: start,
        last: start,
        keys: Vec::new(),
    };
    assert_eq!(suppression(alert), expected);
    let json = alert.to_json().unwrap();
    assert_eq!(Alert::from_json(json.as_bytes()).unwrap(), *alert);
    // 20 alerts, the marker's and the suppression.
    assert_eq!((report.alerts, report.held_back), (22, 980));
}

#[test]
fn the_next_alert_of_the_rule_carries_the_count() {
    let rules = vec![loaded("TW-IDN-001", "low", ""), marker()];
    let running = start(rules, Vec::new(), 64);
    let start = engine::Clock::wall(&running.clock);
    assert_eq!(running.fail(25).len(), 20);
    running.clock.advance(Duration::from_secs(3));
    let raised = running.fail(1);
    assert_eq!(raised.len(), 1);
    let expected = Suppressed {
        count: 5,
        since: start,
    };
    assert_eq!(raised[0].suppressed, Some(expected));
    raised[0].to_json().unwrap();
    // Nothing is left to report.
    let (rest, report) = running.finish();
    assert!(rest.is_empty(), "{rest:?}");
    assert_eq!(report.held_back, 5);
}

#[test]
fn a_flood_that_stops_is_reported_a_minute_later() {
    let rules = vec![loaded("TW-IDN-001", "high", ""), marker()];
    let running = start(rules, Vec::new(), 64);
    let start = engine::Clock::wall(&running.clock);
    assert_eq!(running.fail(23).len(), 20);
    running.clock.advance(Duration::from_secs(59));
    // The first settles the check at 59 s, which may come after its own marker.
    assert!(running.settle().is_empty());
    assert!(running.settle().is_empty());
    running.clock.advance(Duration::from_secs(1));
    let alert = next(&running.alerts);
    assert_eq!(alert.time, engine::Clock::wall(&running.clock));
    assert_eq!(alert.severity, Severity::High);
    let expected = Suppression {
        count: 3,
        first: start,
        last: start,
        keys: Vec::new(),
    };
    assert_eq!(suppression(&alert), expected);
    let (rest, _) = running.finish();
    assert!(rest.is_empty(), "{rest:?}");
}

/// Failed logins from `ip` that make a rule on 2 failures fire.
fn attack(running: &Running, ip: &str) {
    let now = engine::Clock::wall(&running.clock);
    for _ in 0..2 {
        running.bus.publish(failure_at(b"root", ip, now));
    }
}

fn sources(alert: &Alert) -> Vec<String> {
    let shown = |value: &Value| match value {
        Value::Ip(ip) => ip.to_string(),
        other => panic!("not an address: {other:?}"),
    };
    match &alert.body {
        Body::Detection(body) => body.key.iter().map(|part| shown(&part.value)).collect(),
        Body::Suppression(body) => body.keys.iter().map(|k| shown(&k.key[0].value)).collect(),
        other => panic!("no key: {other:?}"),
    }
}

const TWO_FAILURES: &str = "[count]\nby = [\"target.source_ip\"]\nat_least = 2\nwithin = \"2m\"";

#[test]
fn a_source_held_back_behind_decoys_is_named_and_fires_as_soon_as_it_can() {
    let rules = vec![loaded("TW-IDN-001", "high", TWO_FAILURES), marker()];
    let running = start(rules, Vec::new(), 256);
    // 20 decoys take every token of the rule, then the real attack.
    for n in 0..20 {
        attack(&running, &format!("10.0.0.{n}"));
    }
    attack(&running, "203.0.113.7");
    let raised = running.settle();
    assert_eq!(raised.len(), 20);
    assert!(!raised.iter().any(|alert| sources(alert) == ["203.0.113.7"]));

    // A token is back: the next failure of the real source raises its alert, though it fired
    // less than an hour ago.
    running.clock.advance(Duration::from_secs(3));
    let raised = running.fail(1);
    assert_eq!(raised.len(), 1);
    assert_eq!(sources(&raised[0]), ["203.0.113.7"]);
    // The count is not carried by it: it has a name to report.
    assert_eq!(raised[0].suppressed, None);
    // Raised, it now waits an hour.
    running.clock.advance(Duration::from_secs(3));
    assert!(running.fail(1).is_empty());

    let (rest, _) = running.finish();
    assert_eq!(rest.len(), 1, "{rest:?}");
    assert_eq!(suppression(&rest[0]).count, 1);
    assert_eq!(sources(&rest[0]), ["203.0.113.7"]);
    rest[0].to_json().unwrap();
}

#[test]
fn a_source_decoys_keep_holding_back_is_still_named() {
    let rules = vec![loaded("TW-IDN-001", "high", TWO_FAILURES), marker()];
    let running = start(rules, Vec::new(), 256);
    for n in 0..20 {
        attack(&running, &format!("10.0.0.{n}"));
    }
    attack(&running, "203.0.113.7");
    assert_eq!(running.settle().len(), 20);
    // Each token that comes back goes to a new decoy.
    for n in 0..5 {
        running.clock.advance(Duration::from_secs(3));
        attack(&running, &format!("10.0.1.{n}"));
        assert_eq!(running.settle().len(), 1);
    }
    let (rest, _) = running.finish();
    assert_eq!(sources(&rest[0]), ["203.0.113.7"]);
}

#[test]
fn events_missed_just_before_the_engine_stops_are_reported() {
    let mut builder = EventBus::builder();
    let events = builder.subscribe("engine", NonZeroUsize::new(1).unwrap());
    let bus = builder.build();
    let missed = |bus: &Bus<Event>, count: usize| {
        for _ in 0..count {
            bus.publish(failure(b"root", "203.0.113.7"));
        }
    };
    missed(&bus, 10);
    let (sender, alerts) = mpsc::sync_channel(64);
    let clock = FakeClock::new();
    let setup = setup(Vec::new(), Vec::new());
    let engine = engine::spawn_with_clock(events, setup, sender, clock).unwrap();
    // The first report; then more are missed, within the hour, and the engine stops.
    next(&alerts);
    missed(&bus, 1000);
    let total = engine_drops(&bus);
    drop(bus);
    engine.join().unwrap();
    let alert = next(&alerts);
    let expected = EventsDropped {
        dropped: total - 9,
        dropped_total: total,
    };
    assert_eq!(alert.body, Body::EventsDropped(expected));
    assert!(alerts.try_recv().is_err());
}

#[test]
fn every_alert_the_engine_raised_is_in_the_journal_once_everything_stopped() {
    // 30 rules raise 200 alerts on a flood, over a channel of one: storage lags the engine, and
    // the bus closes while most of the work is still queued.
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("journal");
    let (journal, _report) = Journal::open(&dir, JournalConfig::default()).unwrap();
    let rules: Vec<LoadedRule> = (1..=30)
        .map(|n| loaded(&format!("TW-IDN-{n:03}"), "low", ""))
        .collect();
    let mut builder = EventBus::builder();
    let events = builder.subscribe("engine", NonZeroUsize::new(4096).unwrap());
    let stored = builder.subscribe("storage", NonZeroUsize::new(4096).unwrap());
    let bus = builder.build();
    let (sender, alerts) = mpsc::sync_channel(1);
    let host = Hostname::new("tw-host").unwrap();
    let storage = storage::spawn(stored, journal, alerts, host, HistoryKeeper::default()).unwrap();
    let engine =
        engine::spawn_with_clock(events, setup(rules, Vec::new()), sender, FakeClock::new())
            .unwrap();
    for _ in 0..500 {
        bus.publish(failure(b"root", "203.0.113.7"));
    }
    drop(bus);
    let raised = engine.join().unwrap();
    let written = storage.join().unwrap();
    assert_eq!((raised.events, written.written), (500, 500));
    // The 30 suppression alerts raised when the engine stops are there too.
    assert!(raised.alerts > 200, "{raised:?}");
    assert_eq!(raised.not_handed_over, 0);
    assert_eq!(
        (written.alerts_written, written.alerts_lost),
        (raised.alerts, 0)
    );
    let in_journal = journal::read(&dir)
        .unwrap()
        .filter(|entry| matches!(entry, Ok(Entry::Alert { .. })))
        .count();
    assert_eq!(in_journal as u64, raised.alerts);
}

#[test]
fn a_journal_found_tampered_with_raises_tw_self_006_at_start() {
    let restarted = JournalRestarted {
        quarantine: "quarantine/2026-12-18T100000Z".to_owned(),
        last_seq: Some(41),
        last_hash: Some(Sha256::from_bytes([9; 32])),
        reason: "é".repeat(2000),
    };
    let mut builder = EventBus::builder();
    let events = builder.subscribe("engine", NonZeroUsize::new(4).unwrap());
    let bus = builder.build();
    let (sender, alerts) = mpsc::sync_channel(4);
    let setup = EngineSetup {
        tampered: Some(restarted.clone()),
        ..setup(Vec::new(), Vec::new())
    };
    let engine = engine::spawn(events, setup, sender).unwrap();
    drop(bus);
    engine.join().unwrap();
    let alert = next(&alerts);
    assert_eq!(
        (alert.feature.as_str(), alert.severity),
        ("TW-SELF-006", Severity::Critical)
    );
    // Cut to the format's limit.
    let expected = JournalRestarted {
        reason: "é".repeat(512),
        ..restarted
    };
    assert_eq!(alert.body, Body::JournalRestarted(expected));
    alert.to_json().unwrap();
}

#[test]
fn the_engine_shows_what_happened_to_each_rule() {
    let rules = vec![
        loaded("TW-IDN-001", "low", ""),
        loaded("TW-IDN-002", "high", TWO_FAILURES),
        marker(),
    ];
    let running = start(rules, Vec::new(), 64);
    let view = running.engine.rules();
    let now = engine::Clock::wall(&running.clock);
    let shifted = |seconds: i128| {
        Timestamp::from_unix_nanos(now.as_unix_nanos() + seconds * 1_000_000_000).unwrap()
    };
    for time in [
        now,
        now,
        shifted(301),
        shifted(302),
        shifted(-3601),
        shifted(-3602),
        shifted(-3603),
        shifted(-121),
    ] {
        running
            .bus
            .publish(failure_at(b"root", "203.0.113.7", time));
    }
    running.fail(17);
    running.finish();
    let shown = view.read();
    let ids: Vec<&str> = shown.iter().map(|rule| rule.id.as_str()).collect();
    assert_eq!(ids, ["TW-IDN-001", "TW-IDN-002", "TW-IDN-200"]);
    // Every one of the 25 failures fires the first rule: 20 alerts, and one for the 5 held back.
    assert_eq!(
        (shown[0].alerts, shown[0].held_back, shown[0].keys),
        (21, 5, 0)
    );
    assert_eq!(shown[0].sha256, "07".repeat(32));
    let second = &shown[1];
    assert_eq!((second.alerts, second.held_back, second.keys), (1, 0, 1));
    assert_eq!((second.ahead, second.too_old, second.late), (2, 3, 1));
    assert_eq!((second.evicted, second.clock_reset), (0, 0));
}

#[test]
fn an_address_a_rule_fires_for_would_be_banned_and_the_alert_comes_first() {
    let by_source = "[count]\nby = [\"target.source_ip\"]\nat_least = 2\nwithin = \"1m\"\n";
    let running = start_banning(vec![loaded("TW-IDN-001", "high", by_source)]);
    for _ in 0..2 {
        running.bus.publish(failure(b"root", "203.0.113.7"));
        running.bus.publish(failure(b"root", "192.168.1.20"));
    }
    let Running {
        bus,
        engine,
        alerts,
        ..
    } = running;
    let bans = engine.bans();
    drop(bus);
    engine.join().unwrap();
    let raised: Vec<Alert> = alerts.iter().map(|raised| raised.alert).collect();
    let ids: Vec<&str> = raised.iter().map(|alert| alert.feature.as_str()).collect();
    assert_eq!(ids, ["TW-IDN-001", "TW-RSP-001", "TW-IDN-001"]);
    let Body::Ban(ban) = &raised[1].body else {
        panic!("not a ban: {:?}", raised[1]);
    };
    assert_eq!(ban.address, Value::Ip("203.0.113.7".parse().unwrap()));
    assert!(ban.simulated);
    assert_eq!(raised[1].severity, Severity::Info);
    let status = bans.read();
    assert_eq!((status.total, status.active, status.spared), (1, 1, 1));
}

#[test]
fn the_rate_limits_do_not_protect_an_address() {
    // Each event is a firing of its own: far more than a minute lets through.
    let running = start_banning(vec![loaded_about("TW-IDN-001")]);
    for n in 0..200 {
        let ip = format!("203.0.113.{n}");
        running.bus.publish(failure(b"root", &ip));
    }
    let Running {
        bus,
        engine,
        alerts,
        ..
    } = running;
    drop(bus);
    engine.join().unwrap();
    let raised: Vec<Alert> = alerts.iter().map(|raised| raised.alert).collect();
    let count = |id: &str| raised.iter().filter(|a| a.feature.as_str() == id).count();
    assert!(count("TW-IDN-001") <= 21, "{}", count("TW-IDN-001"));
    assert_eq!(count("TW-RSP-001"), 200);
}

/// An engine that says whom it would ban.
fn start_banning(rules: Vec<LoadedRule>) -> Running {
    let setup = EngineSetup {
        bans: bans(Mode::Simulate),
        pauses: Pauses::new(PauseMode::Off, PauseMode::Off, PauseMode::Off, None),
        network: NetworkWatch::default(),
        stopper: Stopper::default(),
        ..setup(rules, Vec::new())
    };
    start_with(setup, 512)
}

/// A rule that fires on each failed login, about its address.
fn loaded_about(id: &str) -> LoadedRule {
    let text = format!(
        "format = \"tw.rule/1\"\nid = \"{id}\"\ntitle = \"Failed logins\"\n\
         severity = \"low\"\nattack = [\"T1110\"]\nlearn = \"ssh-bruteforce\"\n\
         category = \"authentication\"\nabout = [\"target.source_ip\"]\n\n[[match]]\n\
         field = \"target.outcome\"\nequals = \"failure\"\n"
    );
    let file = PathBuf::from(format!("{DIR}/identity/{id}.toml"));
    LoadedRule {
        rule: Rule::from_toml(&file, text.as_bytes()).unwrap(),
        file,
        sha256: Sha256::from_bytes([7; 32]),
    }
}

#[test]
fn what_a_ban_would_stop_is_counted_and_written_when_the_engine_stops() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = BansConfig::default();
    config.file = dir.path().join("bans.json");
    let setup = EngineSetup {
        bans: Bans::open(&config),
        pauses: Pauses::new(PauseMode::Off, PauseMode::Off, PauseMode::Off, None),
        network: NetworkWatch::default(),
        stopper: Stopper::default(),
        ..setup(vec![loaded_about("TW-IDN-001")], Vec::new())
    };
    let running = start_with(setup, 64);
    for _ in 0..4 {
        running.bus.publish(failure(b"root", "203.0.113.7"));
    }
    let Running { bus, engine, .. } = running;
    let bans = engine.bans();
    drop(bus);
    engine.join().unwrap();
    assert_eq!(
        bans.read().latest[0].events,
        3,
        "all but the one that banned"
    );
    let written = std::fs::read_to_string(&config.file).unwrap();
    assert!(written.contains("\"203.0.113.7\""), "{written}");
    assert!(written.contains("\"events\":3"), "{written}");
}

/// A rule on who reads secrets, as it ships.
fn secrets_rule(id: &str) -> LoadedRule {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../rules/files/{id}.toml"));
    let text = std::fs::read(&file).unwrap();
    LoadedRule {
        rule: Rule::from_toml(&file, &text).unwrap(),
        file: PathBuf::from(format!("{DIR}/files/{id}.toml")),
        sha256: Sha256::from_bytes([7; 32]),
    }
}

#[test]
fn a_program_the_owner_allows_raises_nothing() {
    let mut allowed = tw_core::config::Allowed::default();
    allowed.secrets.allow = vec![PathBuf::from("/opt/backup")];
    let setup = EngineSetup {
        allowed,
        ..setup(vec![secrets_rule("TW-FIL-014")], Vec::new())
    };
    let running = start_with(setup, 64);
    for exe in ["/opt/backup/bin/run", "/usr/bin/node"] {
        let mut event = failure(b"x", "203.0.113.7");
        event.body = tw_schema::Body::Act {
            actor: Process {
                pid: 4242,
                ppid: Some(1),
                uid: 1000,
                exe: FilePath::new(exe).unwrap(),
            },
            target: Target::File(tw_schema::FileTarget {
                path: FilePath::new("/home/alice/.ssh/id_rsa").unwrap(),
                secret: Some(tw_schema::Secret::SshKey),
                scrambled: false,
                script: None,
                assistant: None,
            }),
        };
        running.bus.publish(event);
    }
    let (alerts, report) = running.finish();
    assert_eq!((report.events, alerts.len()), (2, 1));
    let Body::Detection(detection) = &alerts[0].body else {
        panic!("{:?}", alerts[0]);
    };
    let node = tw_schema::RawText::new("/usr/bin/node").unwrap();
    assert_eq!(detection.key[0].value, Value::Text(node));
}

/// The rule about SSH keys that comes with Tracewarden, and one that follows it.
fn keys_that_leave() -> Vec<LoadedRule> {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/files/TW-FIL-014.toml");
    let read = std::fs::read_to_string(&file).unwrap();
    let leaves = "format = \"tw.rule/2\"\nid = \"TW-NET-200\"\ntitle = \"t\"\nseverity = \"critical\"\n\
                  attack = [\"T1041\"]\nlearn = \"stolen-secrets\"\ncategory = \"connection\"\n\
                  about = [\"actor.exe\"]\n\n[[match]]\nfield = \"target.protocol\"\nequals = \"tcp\"\n\n\
                  [after]\nrules = [\"TW-FIL-014\"]\nwithin = \"10m\"\n";
    // The one that follows comes first: the order of the files says nothing.
    [("TW-NET-200", leaves), ("TW-FIL-014", read.as_str())]
        .map(|(id, text)| {
            let file = PathBuf::from(format!("{DIR}/x/{id}.toml"));
            LoadedRule {
                rule: Rule::from_toml(&file, text.as_bytes()).unwrap(),
                file,
                sha256: Sha256::from_bytes([7; 32]),
            }
        })
        .into()
}

/// The process `pid` of `exe` opens a key.
fn opens(running: &Running, pid: u32, exe: &str) {
    let file = Target::File(tw_schema::FileTarget {
        path: FilePath::new("/home/alice/.ssh/id_rsa").unwrap(),
        secret: Some(tw_schema::Secret::SshKey),
        scrambled: false,
        script: None,
        assistant: None,
    });
    acts(running, pid, exe, file);
}

/// The process `pid` of `exe` opens a key, then goes to the Internet.
fn opens_and_goes(running: &Running, pid: u32, exe: &str) {
    opens(running, pid, exe);
    let connection = Target::Connection(tw_schema::ConnectionTarget {
        protocol: tw_schema::Protocol::Tcp,
        program: FilePath::new(exe).unwrap(),
        ip: "203.0.113.7".parse().unwrap(),
        port: 443,
        is_new: true,
    });
    acts(running, pid, exe, connection);
}

fn acts(running: &Running, pid: u32, exe: &str, target: Target) {
    let mut event = failure_at(b"x", "203.0.113.7", engine::Clock::wall(&running.clock));
    event.body = tw_schema::Body::Act {
        actor: Process {
            pid,
            ppid: Some(1),
            uid: 1000,
            exe: FilePath::new(exe).unwrap(),
        },
        target,
    };
    running.bus.publish(event);
}

/// What the engine shows of the approvals, once `is_it` is true: it shows them after each event, not before the alert.
fn shown_approvals(
    running: &Running,
    is_it: fn(&tw_api::ApprovalsStatus) -> bool,
) -> tw_api::ApprovalsStatus {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let shown = running.engine.approvals().read();
        if is_it(&shown) {
            return shown;
        }
        assert!(Instant::now() < deadline, "{shown:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The script reads a token, and `sha256` is what is in it.
fn script_reads(running: &Running, script: &str, sha256: u8) {
    let mut event = failure(b"x", "203.0.113.7");
    event.body = tw_schema::Body::Act {
        actor: Process {
            pid: 4242,
            ppid: Some(1),
            uid: 1000,
            exe: FilePath::new("/usr/bin/python3.14").unwrap(),
        },
        target: Target::File(tw_schema::FileTarget {
            path: FilePath::new("/home/alice/.aws/credentials").unwrap(),
            secret: Some(tw_schema::Secret::ServerKey),
            scrambled: false,
            script: Some(FilePath::new(script).unwrap()),
            assistant: None,
        }),
    };
    event.seals = vec![Seal {
        path: FilePath::new(script).unwrap(),
        sha256: Sha256::from_bytes([sha256; 32]),
    }];
    running.bus.publish(event);
}

#[test]
fn what_the_owner_says_is_normal_raises_nothing_until_it_changes() {
    let dir = tempfile::tempdir().unwrap();
    let approvals = dir.path().join("approvals.json");
    let setup = EngineSetup {
        approvals: approvals.clone(),
        stories: Stories::default(),
        ..setup(vec![secrets_rule("TW-FIL-018")], Vec::new())
    };
    let running = start_with(setup, 64);
    let mine = "/home/alice/deploy.py";
    script_reads(&running, mine, 1);
    let raised = next_raised(&running.alerts);
    let asked = raised.asked.unwrap();
    assert_eq!(
        (asked.right.as_str(), asked.refused, asked.changed),
        ("tokens", None, false)
    );
    assert_eq!(asked.script.as_ref().unwrap().as_str(), mine);

    let approved = |path: &str, sha256| Approved {
        path: FilePath::new(path).unwrap(),
        sha256,
    };
    let list = Approvals(vec![Approval {
        id: EventId::generate(),
        right: Right::Tokens,
        program: approved("/usr/bin/python3.14", None),
        script: Some(approved(mine, Some(Sha256::from_bytes([1; 32])))),
        tool: None,
        at: Timestamp::now(),
    }]);
    tw_os::approvals::save(&approvals, &list).unwrap();
    // Nobody restarts anything: the file is looked at every second.
    running.clock.advance(Duration::from_secs(2));
    script_reads(&running, mine, 1);
    script_reads(&running, "/home/alice/other.py", 1);
    script_reads(&running, mine, 2);
    let asked = [(); 2].map(|()| next_raised(&running.alerts).asked.unwrap());
    let said = asked.map(|asked| (asked.script.unwrap().as_str().to_owned(), asked.changed));
    assert_eq!(
        said,
        [
            ("/home/alice/other.py".to_owned(), false),
            (mine.to_owned(), true)
        ]
    );
    let shown = shown_approvals(&running, |shown| shown.list.len() == 1);
    assert_eq!(shown.trouble, "");
    assert!(shown.list[0].sealed);

    // A file that nobody can read approves nothing.
    std::fs::write(&approvals, "{}").unwrap();
    running.clock.advance(Duration::from_secs(2));
    script_reads(&running, mine, 1);
    assert!(next_raised(&running.alerts).asked.is_some());
    let shown = shown_approvals(&running, |shown| shown.list.is_empty());
    assert_ne!(shown.trouble, "");
}

#[test]
fn a_rule_that_follows_another_knows_who_that_one_trusts_and_whom_the_owner_allows() {
    let mut allowed = tw_core::config::Allowed::default();
    allowed.secrets.allow = vec![PathBuf::from("/opt/backup")];
    let setup = EngineSetup {
        allowed,
        ..setup(keys_that_leave(), Vec::new())
    };
    let running = start_with(setup, 64);
    opens_and_goes(&running, 40, "/usr/bin/ssh");
    opens_and_goes(&running, 41, "/opt/backup/bin/run");
    opens_and_goes(&running, 42, "/usr/bin/node");
    let (alerts, _) = running.finish();
    let said: Vec<_> = alerts.iter().map(|alert| alert.feature.as_str()).collect();
    assert_eq!(said, ["TW-FIL-014", "TW-NET-200"]);
    let Body::Detection(detection) = &alerts[1].body else {
        panic!("{:?}", alerts[1]);
    };
    let node = tw_schema::RawText::new("/usr/bin/node").unwrap();
    assert_eq!(detection.key[0].value, Value::Text(node));
    assert_eq!(detection.collected[0].field, "target.path");
    assert_eq!(detection.events.len(), 2);
}

#[test]
fn an_alert_that_is_held_back_still_counts_for_the_rule_that_follows() {
    let running = start(keys_that_leave(), Vec::new(), 512);
    // Decoys first, that only read: the limits hold back what comes after.
    for pid in 100..160 {
        opens(&running, pid, &format!("/tmp/{pid}"));
    }
    opens_and_goes(&running, 42, "/usr/bin/node");
    let (alerts, report) = running.finish();
    assert!(report.held_back > 0);
    let node = Value::Text(tw_schema::RawText::new("/usr/bin/node").unwrap());
    let about_node: Vec<_> = alerts
        .iter()
        .filter(|alert| matches!(&alert.body, Body::Detection(said) if said.key[0].value == node))
        .map(|alert| alert.feature.as_str())
        .collect();
    assert_eq!(about_node, ["TW-NET-200"]);
}

/// An assistant reads a key, then goes to the Internet: what it did is told once, as what it is, and the rule that follows the other one still knows.
#[test]
fn a_rule_told_in_the_place_of_another_leaves_it_to_those_that_follow_it() {
    let instead = "format = \"tw.rule/4\"\nid = \"TW-AI-200\"\ntitle = \"t\"\nseverity = \"high\"\n\
                   attack = [\"T1552.004\"]\nlearn = \"stolen-secrets\"\ncategory = \"file\"\n\
                   about = [\"actor.exe\"]\ninstead_of = [\"TW-FIL-014\"]\n\n\
                   [[match]]\nfield = \"target.assistant\"\npresent = true\n";
    let file = PathBuf::from(format!("{DIR}/x/TW-AI-200.toml"));
    let mut rules = keys_that_leave();
    rules.insert(
        0,
        LoadedRule {
            rule: Rule::from_toml(&file, instead.as_bytes()).unwrap(),
            file,
            sha256: Sha256::from_bytes([7; 32]),
        },
    );
    let running = start(rules, Vec::new(), 64);
    let reads = |pid: u32, assistant: Option<&str>| {
        let file = Target::File(tw_schema::FileTarget {
            path: FilePath::new("/home/alice/.ssh/id_rsa").unwrap(),
            secret: Some(tw_schema::Secret::SshKey),
            scrambled: false,
            script: None,
            assistant: assistant.map(|name| tw_schema::ToolName::new(name).unwrap()),
        });
        acts(&running, pid, "/usr/bin/cat", file);
    };
    reads(40, Some("Claude Code"));
    // The same by hand, a moment later: that the first was not told holds nothing back.
    reads(41, None);
    opens_and_goes(&running, 42, "/usr/bin/node");
    reads(43, Some("Claude Code"));
    let (alerts, _) = running.finish();
    let said: Vec<_> = alerts.iter().map(|alert| alert.feature.as_str()).collect();
    assert_eq!(
        said,
        [
            "TW-AI-200",
            "TW-FIL-014",
            "TW-FIL-014",
            "TW-NET-200",
            "TW-AI-200"
        ]
    );
}
