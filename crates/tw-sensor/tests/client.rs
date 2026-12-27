//! The sensor's connection to tw-core: ordered delivery, reconnection, and a queue that drops
//! and counts rather than grows. A plain `UnixListener` stands in for tw-core.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::fs;
use std::io::BufReader;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use tw_os::net::{UnixListener, UnixStream};
use tw_schema::framing;
use tw_schema::{
    Action, Argv, Body, Event, EventId, FilePath, Hostname, Process, ProcessTarget, Source, Start,
    Target, Timestamp,
};
use tw_sensor::client::{Client, ClientConfig, ClientStats, EventSender, Offer, Settled};

const PATIENCE: Duration = Duration::from_secs(5);

fn event(n: usize) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("test-host").unwrap(),
        source: Source::new("tw-sensor.heartbeat").unwrap(),
        action: Action::new("heartbeat").unwrap(),
        body: Body::Act {
            actor: Process {
                pid: 100,
                ppid: Some(1),
                uid: 0,
                exe: FilePath::new("/usr/bin/tw-sensor").unwrap(),
            },
            target: Target::Process(ProcessTarget {
                exe: FilePath::new("/usr/bin/tw-sensor").unwrap(),
                argv: Argv::truncating(["tw-sensor".to_owned(), n.to_string()]),
                start: Start::default(),
            }),
        },
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

fn socket_path(dir: &tempfile::TempDir) -> PathBuf {
    dir.path().join("sensor.sock")
}

/// Fast backoff, so tests do not wait seconds for a reconnection.
fn config(path: &Path) -> ClientConfig {
    let mut config = ClientConfig::new(path.to_path_buf());
    config.backoff_min = Duration::from_millis(10);
    config.backoff_max = Duration::from_millis(50);
    config
}

/// Accepts the client's connection and checks its preamble, as tw-core does.
fn accept(listener: &UnixListener) -> BufReader<UnixStream> {
    let (stream, _) = listener.accept().unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut reader = BufReader::new(stream);
    framing::read_preamble(&mut reader).unwrap();
    reader
}

fn next_event(reader: &mut BufReader<UnixStream>) -> Event {
    framing::read_frame(reader).unwrap().unwrap()
}

fn wait_for(client: &Client, done: impl Fn(&ClientStats) -> bool) -> ClientStats {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let stats = client.stats();
        if done(&stats) {
            return stats;
        }
        assert!(
            Instant::now() < deadline,
            "stats never got there: {stats:?}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Stops the client on another thread, so a stop that hangs fails the test.
fn stop_promptly(client: Client) -> ClientStats {
    let (done, stopped) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(client.stop());
    });
    stopped
        .recv_timeout(Duration::from_secs(2))
        .expect("stop did not return promptly")
}

/// Offers `count` events from another thread and returns how many were queued, so a `send`
/// that blocks fails the test instead of hanging it.
fn offer(sender: &EventSender, count: usize) -> usize {
    let sender = sender.clone();
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        let queued = (0..count).filter(|n| sender.send(&event(*n))).count();
        let _ = done.send(queued);
    });
    finished
        .recv_timeout(PATIENCE)
        .expect("send blocked instead of dropping")
}

/// Every event offered was either queued or dropped, and every queued one was sent, lost on a
/// broken connection, or is still queued.
fn assert_accounted(stats: &ClientStats, offered: u64) {
    assert_eq!(stats.enqueued + stats.dropped, offered, "{stats:?}");
    assert_eq!(
        stats.sent + stats.lost + stats.queued(),
        stats.enqueued,
        "{stats:?}"
    );
}

#[test]
fn events_arrive_in_order_after_the_preamble() {
    let dir = tempfile::tempdir().unwrap();
    let path = socket_path(&dir);
    let listener = UnixListener::bind(&path).unwrap();
    let client = Client::start(config(&path)).unwrap();
    let sender = client.sender();
    let events: Vec<Event> = (0..5).map(event).collect();
    for e in &events {
        assert!(sender.send(e));
    }
    let mut conn = accept(&listener);
    for e in &events {
        assert_eq!(&next_event(&mut conn), e);
    }
    let stats = wait_for(&client, |s| s.sent == 5);
    assert_eq!((stats.connects, stats.dropped, stats.lost), (1, 0, 0));
    assert!(stats.connected);
    assert_accounted(&stop_promptly(client), 5);
}

#[test]
fn the_client_reconnects_after_tw_core_restarts_and_resumes() {
    let dir = tempfile::tempdir().unwrap();
    let path = socket_path(&dir);
    let listener = UnixListener::bind(&path).unwrap();
    let client = Client::start(config(&path)).unwrap();
    let sender = client.sender();

    assert!(sender.send(&event(0)));
    let mut conn = accept(&listener);
    assert_eq!(next_event(&mut conn).target(), event(0).target());
    // tw-core stops: its socket and connection go away.
    drop(conn);
    drop(listener);
    fs::remove_file(&path).unwrap();
    // An idle client notices the closed connection before it has anything to send.
    wait_for(&client, |s| !s.connected);

    // Events sent while tw-core is down wait in the queue.
    assert!(sender.send(&event(1)));
    assert!(sender.send(&event(2)));
    let listener = UnixListener::bind(&path).unwrap();
    let mut conn = accept(&listener);
    assert_eq!(next_event(&mut conn).target(), event(1).target());
    assert_eq!(next_event(&mut conn).target(), event(2).target());

    let stats = wait_for(&client, |s| s.sent == 3);
    assert_eq!((stats.connects, stats.lost, stats.dropped), (2, 0, 0));
    assert_accounted(&stop_promptly(client), 3);
}

#[test]
fn without_tw_core_the_queue_fills_then_drops_and_counts() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config(&socket_path(&dir));
    config.queue_events = NonZeroUsize::new(8).unwrap();
    let client = Client::start(config).unwrap();
    let sender = client.sender();
    let accepted = offer(&sender, 100);
    assert_eq!(accepted, 8);
    let stats = client.stats();
    assert_eq!((stats.enqueued, stats.dropped, stats.sent), (8, 92, 0));
    assert!(!stats.connected);
    assert_accounted(&stop_promptly(client), 100);
}

#[test]
fn the_queue_is_bounded_in_bytes_too() {
    let dir = tempfile::tempdir().unwrap();
    let frame_len = framing::encode_frame(&event(1)).unwrap().len();
    let mut config = config(&socket_path(&dir));
    config.queue_bytes = NonZeroUsize::new(2 * frame_len + frame_len / 2).unwrap();
    let client = Client::start(config).unwrap();
    let sender = client.sender();
    assert_eq!(offer(&sender, 10), 2);
    let stats = client.stats();
    assert_eq!((stats.enqueued, stats.dropped), (2, 8), "{stats:?}");
    assert_accounted(&stop_promptly(client), 10);
}

#[test]
fn an_offer_waits_instead_of_being_dropped_and_its_source_knows_what_left() {
    let dir = tempfile::tempdir().unwrap();
    let path = socket_path(&dir);
    let frame_len = framing::encode_frame(&event(1)).unwrap().len();
    for bounded_in_bytes in [false, true] {
        let mut config = config(&path);
        if bounded_in_bytes {
            config.queue_bytes = NonZeroUsize::new(2 * frame_len + frame_len / 2).unwrap();
        } else {
            config.queue_events = NonZeroUsize::new(2).unwrap();
        }
        let client = Client::start(config).unwrap();
        let sender = client.sender();
        let settled = Settled::default();
        for n in 0..2 {
            assert_eq!(sender.offer(&event(n), &settled), Offer::Queued);
        }
        for _ in 0..3 {
            assert_eq!(sender.offer(&event(2), &settled), Offer::Full);
        }
        let stats = client.stats();
        assert_eq!((stats.enqueued, stats.dropped), (2, 0), "{stats:?}");
        assert_eq!(settled.count(), 0);

        // tw-core is back: the queue empties, and there is room again.
        let listener = UnixListener::bind(&path).unwrap();
        let mut conn = accept(&listener);
        wait_for(&client, |s| s.sent == 2);
        assert_eq!(settled.count(), 2);
        assert_eq!(sender.offer(&event(2), &settled), Offer::Queued);
        // Another source's events are not counted.
        assert!(sender.send(&event(3)));
        for n in 0..4 {
            assert_eq!(next_event(&mut conn).target(), event(n).target());
        }
        wait_for(&client, |s| s.sent == 4);
        assert_eq!(settled.count(), 3);

        assert_accounted(&stop_promptly(client), 4);
        assert_eq!(sender.offer(&event(4), &settled), Offer::Refused);
        fs::remove_file(&path).unwrap();
    }
}

#[test]
fn a_slow_tw_core_makes_the_sensor_drop_and_count_not_grow() {
    let dir = tempfile::tempdir().unwrap();
    let path = socket_path(&dir);
    let listener = UnixListener::bind(&path).unwrap();
    let mut config = config(&path);
    config.queue_events = NonZeroUsize::new(8).unwrap();
    let client = Client::start(config).unwrap();
    let sender = client.sender();
    wait_for(&client, |s| s.connected);
    // tw-core accepts, then never reads again: the socket buffer fills, then the queue.
    let stalled = accept(&listener);

    const OFFERED: u64 = 10_000;
    offer(&sender, OFFERED as usize);
    let stats = stop_promptly(client);
    assert_accounted(&stats, OFFERED);
    // What is held at once is bounded by the queue and the kernel's socket buffer (a few
    // hundred heartbeats), never by the number of events offered. The writer also keeps the
    // one frame the stop interrupted, for a resend: the queue's 8 plus that one.
    assert!(stats.queued() <= 8 + 1, "{stats:?}");
    assert!(stats.dropped > OFFERED / 2, "{stats:?}");
    drop(stalled);
}

#[test]
fn sending_after_stop_drops_and_reports_it() {
    let dir = tempfile::tempdir().unwrap();
    let client = Client::start(config(&socket_path(&dir))).unwrap();
    let sender = client.sender();
    stop_promptly(client);
    assert!(!sender.send(&event(1)));
}

#[test]
fn stop_is_prompt_even_during_a_long_backoff() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = ClientConfig::new(socket_path(&dir));
    config.backoff_min = Duration::from_secs(30);
    config.backoff_max = Duration::from_secs(30);
    let client = Client::start(config).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    stop_promptly(client);
}

#[test]
fn a_frame_interrupted_by_a_restart_is_resent_first_and_only_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = socket_path(&dir);
    let listener = UnixListener::bind(&path).unwrap();
    let client = Client::start(config(&path)).unwrap();
    let sender = client.sender();

    assert!(sender.send(&event(0)));
    let conn = accept(&listener);
    wait_for(&client, |s| s.sent == 1);
    // tw-core stops as it does now: it stops listening, then closes the connection, reading
    // what the sensor had already written (nothing here).
    drop(listener);
    fs::remove_file(&path).unwrap();
    conn.get_ref().shutdown(std::net::Shutdown::Both).unwrap();
    // Written at once: this write meets the closed connection and fails.
    assert!(sender.send(&event(1)));
    assert!(sender.send(&event(2)));

    let listener = UnixListener::bind(&path).unwrap();
    let mut conn = accept(&listener);
    assert_eq!(next_event(&mut conn).target(), event(1).target());
    assert_eq!(next_event(&mut conn).target(), event(2).target());
    let stats = wait_for(&client, |s| s.sent == 3);
    assert_eq!(
        (stats.connects, stats.lost, stats.dropped),
        (2, 0, 0),
        "{stats:?}"
    );
    assert_accounted(&stop_promptly(client), 3);
}
