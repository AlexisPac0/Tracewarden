//! End to end, in a temporary directory and without root: tw-sensor's client and heartbeat send
//! to tw-core's daemon, events reach the journal in order, and the journal verifies after
//! shutdown, across a tw-core restart too.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tw_api::LastOpen;
use tw_core::config::CoreConfig;
use tw_core::daemon::Daemon;
use tw_core::journal::{self, Entry, Verification};
use tw_core::listener::ListenerCounts;
use tw_schema::{
    Action, Body, Event, EventId, Hostname, LogRecord, Outcome, Source, Target, Timestamp,
};
use tw_sensor::client::{Client, ClientConfig};
use tw_sensor::heartbeat::{Beating, Heartbeat, SOURCE};

const PATIENCE: Duration = Duration::from_secs(10);
const BEAT: Duration = Duration::from_millis(20);

struct Paths {
    _dir: tempfile::TempDir,
    socket: PathBuf,
    journal: PathBuf,
    /// A rules folder that does not exist: every daemon raises one TW-SELF-009 alert, whatever
    /// the machine holds in `/etc/tracewarden/rules`.
    rules: PathBuf,
}

fn paths() -> Paths {
    let dir = tempfile::tempdir().unwrap();
    Paths {
        socket: dir.path().join("run").join("sensor.sock"),
        journal: dir.path().join("journal"),
        rules: dir.path().join("rules"),
        _dir: dir,
    }
}

fn config(paths: &Paths) -> CoreConfig {
    let mut config = CoreConfig::new(
        paths.socket.clone(),
        if cfg!(windows) { 0 } else { tw_os::user_id() },
        paths.journal.clone(),
    );
    config.rules.dir = paths.rules.clone();
    config
}

fn sensor(socket: &Path) -> (Client, Beating) {
    let mut config = ClientConfig::new(socket.to_path_buf());
    config.backoff_min = Duration::from_millis(10);
    config.backoff_max = Duration::from_millis(50);
    let client = Client::start(config).unwrap();
    let beating = Heartbeat::for_this_process()
        .unwrap()
        .spawn(client.sender(), BEAT)
        .unwrap();
    (client, beating)
}

fn wait_for(daemon: &Daemon, done: impl Fn(&ListenerCounts) -> bool) -> ListenerCounts {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let counts = daemon.listener_counts();
        if done(&counts) {
            return counts;
        }
        assert!(Instant::now() < deadline, "never got there: {counts:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The heartbeat counter of each event in the journal, in journal order.
fn journaled_counters(dir: &Path) -> Vec<u64> {
    match journal::verify(dir).unwrap() {
        Verification::Intact(_) => {}
        Verification::Broken(broken) => panic!("the journal does not verify: {broken:?}"),
    }
    journal::read(dir)
        .unwrap()
        .filter_map(|entry| match entry.unwrap() {
            Entry::Event { event, .. } => Some(counter(&event)),
            _ => None,
        })
        .collect()
}

fn counter(event: &Event) -> u64 {
    assert_eq!(event.source.as_str(), SOURCE);
    let Some(Target::Process(target)) = event.target() else {
        panic!("a heartbeat targets a process");
    };
    target.argv.args()[2].as_str().parse().unwrap()
}

#[test]
fn heartbeats_reach_the_journal_in_order_and_it_verifies() {
    let paths = paths();
    let daemon = Daemon::start(&config(&paths)).unwrap();
    let (client, beating) = sensor(&paths.socket);
    wait_for(&daemon, |c| c.events >= 5);

    beating.stop();
    let sensor_stats = client.stop();
    // The sensor closed its connection: tw-core has read and published everything sent.
    let counts = wait_for(&daemon, |c| c.closed_clean == 1);
    let (final_counts, storage) = daemon.shutdown();
    let storage = storage.unwrap();

    assert_eq!(final_counts, counts);
    assert_eq!(counts.events, sensor_stats.sent);
    assert_eq!(storage.written, counts.events);
    assert_eq!((storage.failed, counts.faults()), (0, 0));
    let counters = journaled_counters(&paths.journal);
    let expected: Vec<u64> = (0..sensor_stats.sent).collect();
    assert_eq!(counters, expected, "every heartbeat, in order, none twice");
    assert!(!paths.socket.exists(), "the socket is removed on shutdown");
}

#[test]
fn the_sensor_survives_a_tw_core_restart_and_resumes() {
    let paths = paths();
    let (client, beating) = sensor(&paths.socket);

    let first = Daemon::start(&config(&paths)).unwrap();
    wait_for(&first, |c| c.events >= 3);
    let (first_counts, storage) = first.shutdown();
    storage.unwrap();

    let second = Daemon::start(&config(&paths)).unwrap();
    wait_for(&second, |c| c.events >= 3);
    beating.stop();
    // Everything enqueued has left the queue, written or lost.
    wait_until_sent(&client);
    let stats = client.stop();
    wait_for(&second, |c| c.closed_clean == 1);
    let (second_counts, storage) = second.shutdown();
    storage.unwrap();

    // Every heartbeat is accounted for, and none was refused by a full queue.
    assert_eq!(stats.dropped, 0, "{stats:?}");
    assert_eq!(stats.enqueued, stats.sent + stats.lost, "{stats:?}");
    // tw-core stops listening before it closes connections: the sensor never reaches the
    // stopping instance, so exactly one connection per tw-core.
    assert_eq!(stats.connects, 2, "{stats:?}");
    // A clean restart loses nothing: the frame being written when tw-core closed is resent.
    assert_eq!(stats.lost, 0, "{stats:?}");

    // Every heartbeat enqueued is in one chain, exactly once and in order.
    let counters = journaled_counters(&paths.journal);
    let expected: Vec<u64> = (0..stats.enqueued).collect();
    assert_eq!(counters, expected, "{stats:?}");
    assert_eq!(
        counters.len() as u64,
        first_counts.events + second_counts.events
    );
}

/// Waits until the client's queue is empty: every event enqueued was written or lost.
fn wait_until_sent(client: &Client) {
    let deadline = Instant::now() + PATIENCE;
    while client.stats().queued() > 0 {
        assert!(
            Instant::now() < deadline,
            "events stuck in the queue: {:?}",
            client.stats()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_second_daemon_on_the_same_socket_is_refused() {
    let paths = paths();
    let daemon = Daemon::start(&config(&paths)).unwrap();
    let mut other = config(&paths);
    other.journal.dir = paths.journal.with_file_name("other-journal");
    assert!(Daemon::start(&other).is_err());
    daemon.shutdown().1.unwrap();
}

#[test]
fn status_shows_the_sensor_the_counters_and_the_journal() {
    let paths = paths();
    let before = Timestamp::now();
    let daemon = Daemon::start(&config(&paths)).unwrap();
    let status = daemon.status();
    assert_eq!(status.version, tw_os::VERSION);
    assert!(before <= status.started_at && status.started_at <= Timestamp::now());
    assert!(status.sensor.connections.is_empty());
    // Nothing yet, or the engine's alert about the missing rules folder.
    let head = status.journal.head.as_ref().map(|head| head.seq);
    assert!(matches!(head, None | Some(1)), "{head:?}");
    assert_eq!(status.journal.segments, 1);
    assert_eq!(status.journal.last_open, LastOpen::Clean);

    let (client, beating) = sensor(&paths.socket);
    wait_for(&daemon, |c| c.events >= 3);
    beating.stop();
    // Every heartbeat sent is written, after the alert: the journal head reaches the count + 1.
    let deadline = Instant::now() + PATIENCE;
    let status = loop {
        let status = daemon.status();
        let sent = client.stats().sent;
        let head = status.journal.head.as_ref().map(|head| head.seq);
        if status.listener.events == sent && head == Some(sent + 1) {
            break status;
        }
        assert!(Instant::now() < deadline, "never settled: {status:?}");
        std::thread::sleep(Duration::from_millis(5));
    };

    // The missing rules folder: in the rules, and as an alert.
    assert_eq!((status.rules.loaded, status.rules.refused.len()), (0, 1));
    assert_eq!((status.alerts.written, status.alerts.lost), (1, 0));
    assert_eq!(status.alerts.latest[0].feature, "TW-SELF-009");
    // Written before the first event or just after it.
    assert!(status.alerts.latest[0].seq <= 2);

    let sent = client.stats().sent;
    assert_eq!(status.sensor.connections.len(), 1);
    // Windows does not say who connects (ADR 0031).
    let pid = if cfg!(windows) { 0 } else { std::process::id() };
    assert_eq!(status.sensor.connections[0].pid, pid);
    assert!(status.sensor.connections[0].since >= status.started_at);
    assert_eq!(status.listener.accepted, 1);
    assert_eq!(status.bus.published, sent);
    assert_eq!(status.bus.delivered, 2 * sent);
    assert_eq!(status.bus.dropped, 0);
    let subscribers: Vec<(&str, u64)> = status
        .bus
        .subscribers
        .iter()
        .map(|s| (s.name.as_str(), s.delivered))
        .collect();
    assert_eq!(subscribers, [("storage", sent), ("engine", sent)]);
    let head = status.journal.head.clone().unwrap();
    assert_eq!(head.hash.len(), 64);
    assert!(
        head.hash
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );

    client.stop();
    let _ = daemon.shutdown();
    let (reopened, _report) =
        tw_core::journal::Journal::open(&paths.journal, Default::default()).unwrap();
    assert_eq!(reopened.head().map(|a| a.hash.to_string()), Some(head.hash));
}

#[test]
fn status_reports_a_crash_cut_at_the_last_open() {
    let paths = paths();
    let daemon = Daemon::start(&config(&paths)).unwrap();
    let (client, beating) = sensor(&paths.socket);
    wait_for(&daemon, |c| c.events >= 3);
    beating.stop();
    client.stop();
    let _ = daemon.shutdown();
    // A torn last record, as a power cut leaves it.
    let segment = std::fs::read_dir(&paths.journal)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "twj"))
        .unwrap();
    let len = std::fs::metadata(&segment).unwrap().len();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&segment)
        .unwrap()
        .set_len(len - 3)
        .unwrap();

    let daemon = Daemon::start(&config(&paths)).unwrap();
    assert_eq!(
        daemon.status().journal.last_open,
        LastOpen::CrashCut { crashes: 1 }
    );
    let _ = daemon.shutdown();
}

#[test]
fn status_reports_a_quarantine_at_the_last_open() {
    let paths = paths();
    let daemon = Daemon::start(&config(&paths)).unwrap();
    let (client, beating) = sensor(&paths.socket);
    wait_for(&daemon, |c| c.events >= 3);
    beating.stop();
    client.stop();
    let _ = daemon.shutdown();
    // One byte of the last record's event changed: tampering, not a crash.
    let segment = std::fs::read_dir(&paths.journal)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "twj"))
        .unwrap();
    let mut bytes = std::fs::read(&segment).unwrap();
    let at = bytes.len() - 40;
    bytes[at] ^= 0x01;
    std::fs::write(&segment, &bytes).unwrap();

    let daemon = Daemon::start(&config(&paths)).unwrap();
    assert_eq!(
        daemon.status().journal.last_open,
        LastOpen::Quarantined { crashes: 0 }
    );
    let _ = daemon.shutdown();
    // And in the new chain, as a TW-SELF-006 alert that says the same as its restart record.
    let mut restart = None;
    let mut alerted = Vec::new();
    for entry in journal::read(&paths.journal).unwrap() {
        match entry.unwrap() {
            Entry::Restart { restart: found, .. } => restart = Some(found),
            Entry::Alert { alert, .. } => {
                if let tw_schema::alert::Body::JournalRestarted(body) = alert.body {
                    alerted.push(body);
                }
            }
            _ => {}
        }
    }
    let restart = restart.unwrap();
    assert_eq!(alerted.len(), 1);
    assert!(alerted[0].quarantine.starts_with("quarantine/"));
    assert_eq!(alerted[0].quarantine, restart.quarantine);
    assert_eq!(alerted[0].last_seq, restart.last_valid.map(|a| a.seq));
    assert_eq!(
        alerted[0].last_hash.map(|hash| hash.to_string()),
        restart.last_valid.map(|a| a.hash.to_string())
    );
    assert_eq!(alerted[0].reason, restart.reason);
}

/// The name of our primary group, which we can give the API socket without root.
fn my_group() -> String {
    #[cfg(windows)]
    return "not used".to_owned();
    #[cfg(unix)]
    nix::unistd::Group::from_gid(nix::unistd::getegid())
        .unwrap()
        .expect("the test user's primary group has a name")
        .name
}

fn ask(socket: &Path, request: &tw_api::Request) -> tw_api::Response {
    let mut stream = tw_os::net::UnixStream::connect(socket).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    tw_api::write_request(&mut stream, request).unwrap();
    tw_api::read_response(&mut stream).unwrap()
}

fn ask_history(socket: &Path) -> tw_api::History {
    match ask(socket, &tw_api::Request::History) {
        tw_api::Response::History(history) => history,
        other => panic!("expected the history, got {other:?}"),
    }
}

fn ask_status(socket: &Path) -> tw_api::Status {
    match ask(socket, &tw_api::Request::Status) {
        tw_api::Response::Status(status) => *status,
        other => panic!("expected a status, got {other:?}"),
    }
}

#[test]
fn the_api_answers_with_the_daemon_status() {
    let paths = paths();
    let mut config = config(&paths);
    config.api.group = my_group();
    let api_socket = config.api.socket.clone();
    let marker = tw_api::disabled_marker(&api_socket);
    // A reason left by an earlier run is cleared once the API starts.
    std::fs::create_dir_all(api_socket.parent().unwrap()).unwrap();
    std::fs::write(&marker, "stale").unwrap();
    let dir = api_socket.parent().unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o750)).unwrap();
    #[cfg(windows)]
    tw_os::access::make_private(dir).unwrap();

    let daemon = Daemon::start(&config).unwrap();
    assert!(!marker.exists(), "a stale reason is removed");
    let (client, beating) = sensor(&paths.socket);
    wait_for(&daemon, |c| c.events >= 3);
    beating.stop();

    let status = ask_status(&api_socket);
    assert_eq!(status.sensor.connections.len(), 1);
    assert!(status.listener.events >= 3);
    assert_eq!(status.bus.published, status.listener.events);
    client.stop();
    let _ = daemon.shutdown();
    assert!(
        !api_socket.exists(),
        "the API socket is removed on shutdown"
    );
}

#[test]
fn the_history_survives_a_restart() {
    let paths = paths();
    let mut config = config(&paths);
    config.api.group = my_group();
    // Each start raises one alert: the test has no rules.
    for starts in 1..=2 {
        let daemon = Daemon::start(&config).unwrap();
        let deadline = std::time::Instant::now() + PATIENCE;
        while ask_history(&config.api.socket).alerts.len() < starts {
            assert!(std::time::Instant::now() < deadline, "start {starts}");
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = daemon.shutdown();
    }
    let kept = std::fs::read_to_string(paths.journal.with_file_name("history.json")).unwrap();
    assert_eq!(kept.matches("TW-SELF-009").count(), 2, "{kept}");
}

#[cfg(unix)]
#[test]
fn without_its_group_tw_core_runs_without_the_api_and_says_why() {
    let paths = paths();
    let mut config = config(&paths);
    config.api.group = "tw-test-no-such-group".to_owned();
    let api_socket = config.api.socket.clone();
    let marker = tw_api::disabled_marker(&api_socket);

    // Detection and the journal still run.
    let daemon = Daemon::start(&config).unwrap();
    assert!(!api_socket.exists());
    let reason = std::fs::read_to_string(&marker).unwrap();
    assert!(reason.contains("tw-test-no-such-group"), "{reason}");
    assert!(reason.contains("does not exist"), "{reason}");
    assert!(reason.len() <= tw_api::MAX_DISABLED_REASON_BYTES);
    let (client, beating) = sensor(&paths.socket);
    wait_for(&daemon, |c| c.events >= 3);
    beating.stop();
    let sent = client.stop().sent;
    wait_for(&daemon, |c| c.closed_clean == 1);
    let (_, storage) = daemon.shutdown();
    assert_eq!(storage.unwrap().written, sent);

    assert!(!marker.exists(), "the reason is removed on shutdown");
}

#[test]
fn rules_the_daemon_cannot_load_are_reported_in_the_journal() {
    let paths = paths();
    let before = Timestamp::now();
    let daemon = Daemon::start(&config(&paths)).unwrap();
    let (_, storage) = daemon.shutdown();
    let after = Timestamp::now();
    let report = storage.unwrap();
    assert_eq!((report.alerts_written, report.alerts_lost), (1, 0));
    let alerts: Vec<tw_schema::alert::Alert> = journal::read(&paths.journal)
        .unwrap()
        .filter_map(|entry| match entry.unwrap() {
            Entry::Alert { alert, .. } => Some(*alert),
            _ => None,
        })
        .collect();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].feature.as_str(), "TW-SELF-009");
    assert!(before <= alerts[0].time && alerts[0].time <= after);
    let tw_schema::alert::Body::RulesRefused(body) = &alerts[0].body else {
        panic!("not rules_refused: {:?}", alerts[0]);
    };
    assert_eq!(body.loaded, 0);
    // The first folder on the way that fails: `/tmp`, which anyone can write, or the missing
    // rules folder itself, depending on where the machine keeps temporary folders.
    let refused = Path::new(std::str::from_utf8(body.refused[0].file.as_bytes()).unwrap());
    assert!(paths.rules.starts_with(refused), "{refused:?}");
    let reason = &body.refused[0].reason;
    assert!(
        reason == "does not exist"
            || reason.contains("writable by group or others")
            || (cfg!(windows) && reason.starts_with("cannot open")),
        "{reason}"
    );
}

/// A log event as the sensor's journald source sends it.
fn log_event(transport: &str, message: &str) -> Event {
    let record = serde_json::json!({
        "MESSAGE": message, "_EXE": "/usr/sbin/sshd", "_PID": "812", "_UID": "0",
        "_TRANSPORT": transport, "__REALTIME_TIMESTAMP": "1797000000123456", "__CURSOR": "s=1",
    });
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("srv-01").unwrap(),
        source: Source::new("tw-sensor.journald").unwrap(),
        action: Action::new("record").unwrap(),
        body: Body::Log(LogRecord::truncating(record.to_string())),
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

#[test]
fn a_login_record_reaches_the_journal_with_the_attempt_it_reports() {
    let paths = paths();
    let daemon = Daemon::start(&config(&paths)).unwrap();
    let client = Client::start(ClientConfig::new(paths.socket.clone())).unwrap();
    let failed = "Failed password for root from 203.0.113.7 port 51234 ssh2";
    let sent = [
        log_event("syslog", failed),
        // The same text, from someone who only wrote to a log.
        log_event("stdout", failed),
        log_event("syslog", "Server listening on 0.0.0.0 port 22."),
    ];
    for event in &sent {
        assert!(client.sender().send(event));
    }
    // An event is counted before it is parsed: wait for the last one to be read.
    let deadline = Instant::now() + PATIENCE;
    while daemon.status().logins.ignored == 0 {
        assert!(Instant::now() < deadline, "never read");
        std::thread::sleep(Duration::from_millis(5));
    }
    let logins = daemon.status().logins;
    assert_eq!(
        (logins.attempts, logins.ignored),
        (1, 1),
        "one attempt, one record about something else"
    );
    assert_eq!((logins.untrusted, logins.malformed), (1, 0));
    client.stop();
    daemon.shutdown().1.unwrap();

    let events: Vec<Event> = journal::read(&paths.journal)
        .unwrap()
        .filter_map(|entry| match entry.unwrap() {
            Entry::Event { event, .. } => Some(*event),
            _ => None,
        })
        .collect();
    assert_eq!(events.len(), 4);
    assert_eq!([&events[0], &events[2], &events[3]], sent.each_ref());
    let attempt = &events[1];
    assert_eq!(attempt.caused_by, Some(sent[0].id));
    let Some(Target::Authentication(target)) = attempt.target() else {
        panic!("not an attempt: {attempt:?}");
    };
    assert_eq!(target.outcome, Outcome::Failure);
    assert_eq!(target.user.name().as_bytes(), b"root");
    assert_eq!(
        target.source.map(|source| source.ip()),
        Some("203.0.113.7".parse().unwrap())
    );
}

#[cfg(unix)]
#[test]
fn what_is_plugged_in_reaches_the_journal() {
    let paths = paths();
    let sys = paths.rules.with_file_name("sys");
    let key = sys.join("1-1");
    std::fs::create_dir_all(key.join("1-1:1.0")).unwrap();
    for (file, value) in [
        ("devnum", "7"),
        ("idVendor", "0951"),
        ("idProduct", "1666"),
        ("1-1:1.0/bInterfaceClass", "08"),
        ("1-1:1.0/bInterfaceSubClass", "06"),
        ("1-1:1.0/bInterfaceProtocol", "50"),
    ] {
        std::fs::write(key.join(file), format!("{value}\n")).unwrap();
    }
    let mut config = config(&paths);
    config.devices.usb = true;
    config.devices.sys = sys;
    config.devices.interval = Duration::from_millis(10);
    let daemon = Daemon::start(&config).unwrap();
    let deadline = Instant::now() + PATIENCE;
    while !config.devices.file.exists() || daemon.status().bus.published < 1 {
        assert!(Instant::now() < deadline, "no event");
        std::thread::sleep(Duration::from_millis(5));
    }
    let shown = daemon.status().devices;
    assert_eq!((shown.mode.as_str(), shown.present.len()), ("on", 1));
    // Returns: the reader lets go of the bus.
    daemon.shutdown().1.unwrap();
    let devices: Vec<Event> = journal::read(&paths.journal)
        .unwrap()
        .filter_map(|entry| match entry.unwrap() {
            Entry::Event { event, .. } => Some(*event),
            _ => None,
        })
        .collect();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].action.as_str(), "found");
    let Body::Device(device) = &devices[0].body else {
        panic!("{devices:?}");
    };
    assert!(!device.is_new && device.kinds.contains(tw_schema::DeviceKind::Storage));
}
