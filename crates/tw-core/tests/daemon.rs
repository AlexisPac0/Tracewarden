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

use tw_core::config::CoreConfig;
use tw_core::daemon::Daemon;
use tw_core::journal::{self, Entry, Verification};
use tw_core::listener::ListenerCounts;
use tw_schema::{Event, Target};
use tw_sensor::client::{Client, ClientConfig};
use tw_sensor::heartbeat::{Beating, Heartbeat, SOURCE};

const PATIENCE: Duration = Duration::from_secs(10);
const BEAT: Duration = Duration::from_millis(20);

struct Paths {
    _dir: tempfile::TempDir,
    socket: PathBuf,
    journal: PathBuf,
}

fn paths() -> Paths {
    let dir = tempfile::tempdir().unwrap();
    Paths {
        socket: dir.path().join("run").join("sensor.sock"),
        journal: dir.path().join("journal"),
        _dir: dir,
    }
}

fn config(paths: &Paths) -> CoreConfig {
    CoreConfig::new(
        paths.socket.clone(),
        nix::unistd::getuid().as_raw(),
        paths.journal.clone(),
    )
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
    let Target::Process(target) = &event.target else {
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
    let sensor_stats = client.stop();
    wait_for(&second, |c| c.closed_clean == 1);
    let (second_counts, storage) = second.shutdown();
    storage.unwrap();

    assert_eq!(sensor_stats.connects, 2, "{sensor_stats:?}");
    let counters = journaled_counters(&paths.journal);
    assert_eq!(
        counters.len() as u64,
        first_counts.events + second_counts.events
    );
    // Both runs are in one chain, in order. A heartbeat may be missing across the restart
    // (written just as tw-core closed); none is repeated or out of order.
    assert!(
        counters.windows(2).all(|pair| pair[0] < pair[1]),
        "{counters:?}"
    );
    assert!(counters.len() >= 6);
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
