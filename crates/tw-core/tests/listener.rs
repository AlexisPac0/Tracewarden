//! The sensor socket: peer check, framing faults, connection cap, socket file handling.
//!
//! Everything runs in a temporary directory, as the current user: the allowed uid is ours.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::fs;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::num::NonZeroUsize;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tw_core::EventBus;
use tw_core::bus::{Recv, Subscriber};
use tw_core::listener::Memories;
use tw_core::listener::{DRAIN_DEADLINE, Listener, ListenerCounts, ListenerError, MAX_CONNECTIONS};
use tw_os::net::{UnixListener, UnixStream};
use tw_schema::framing::{self, PREAMBLE};
use tw_schema::{
    Action, Argv, Body, Event, EventId, FilePath, Hostname, Process, ProcessTarget, Source, Start,
    Target, Timestamp,
};

const PATIENCE: Duration = Duration::from_secs(5);

/// Picks one counter out of the listener's counts.
type Counter = fn(&ListenerCounts) -> u64;

/// The uid that the listener sees of us: Windows gives none (ADR 0031).
fn my_uid() -> u32 {
    if cfg!(windows) { 0 } else { tw_os::user_id() }
}

/// Leaves the directory `dir` to us.
fn close_to_others(dir: &Path) {
    #[cfg(unix)]
    fs::set_permissions(dir, fs::Permissions::from_mode(0o750)).unwrap();
    #[cfg(windows)]
    tw_os::access::make_private(dir).unwrap();
}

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

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut bytes = u32::try_from(payload.len()).unwrap().to_le_bytes().to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

struct Setup {
    // Kept alive for the duration of the test.
    _dir: tempfile::TempDir,
    path: PathBuf,
    listener: Listener,
    events: Subscriber<Event>,
}

fn bus() -> (EventBus, Subscriber<Event>) {
    let mut builder = EventBus::builder();
    let events = builder.subscribe("test", NonZeroUsize::new(256).unwrap());
    (builder.build(), events)
}

fn start_as(allowed_uid: u32) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run").join("sensor.sock");
    let (bus, events) = bus();
    let listener = Listener::start(&path, allowed_uid, bus, Memories::default()).unwrap();
    Setup {
        _dir: dir,
        path,
        listener,
        events,
    }
}

fn start() -> Setup {
    start_as(my_uid())
}

fn connect(path: &Path) -> UnixStream {
    let stream = UnixStream::connect(path).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    stream
}

/// Waits until the server closes the connection; it never sends anything.
fn assert_closed_by_server(stream: &mut UnixStream) {
    let mut byte = [0_u8; 1];
    match stream.read(&mut byte) {
        Ok(0) => {}
        // Closing with unread data makes the kernel report a reset instead of an end of file.
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        other => panic!("expected the server to close the connection, got {other:?}"),
    }
}

/// Polls the counters until `done` holds; the threads update them asynchronously.
fn wait_for(listener: &Listener, done: impl Fn(&ListenerCounts) -> bool) -> ListenerCounts {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let counts = listener.counts();
        if done(&counts) {
            return counts;
        }
        assert!(
            Instant::now() < deadline,
            "counters never got there: {counts:?}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn received(events: &Subscriber<Event>) -> Arc<Event> {
    match events.recv_timeout(PATIENCE) {
        Recv::Message(event) => event,
        other => panic!("expected an event, got {}", matches!(other, Recv::Closed)),
    }
}

#[test]
fn events_from_the_allowed_peer_reach_the_bus_in_order() {
    let setup = start();
    let sent: Vec<Event> = (0..5).map(event).collect();
    let mut stream = connect(&setup.path);
    stream.write_all(&PREAMBLE).unwrap();
    for e in &sent {
        stream
            .write_all(&framing::encode_frame(e).unwrap())
            .unwrap();
    }
    for e in &sent {
        assert_eq!(&*received(&setup.events), e);
    }
    drop(stream);
    let counts = wait_for(&setup.listener, |c| c.closed_clean == 1);
    assert_eq!((counts.accepted, counts.events), (1, 5));
    assert_eq!(counts.faults(), 0, "{counts:?}");
}

#[test]
fn every_malformed_input_closes_the_connection_and_is_counted() {
    let mut good = framing::encode_frame(&event(1)).unwrap();
    let other_version =
        event(2)
            .to_json()
            .unwrap()
            .replacen(tw_schema::SCHEMA_VERSION, "tw.event/9", 1);
    let with_preamble = |rest: &[u8]| [&PREAMBLE[..], rest].concat();
    good.truncate(good.len() - 1);
    let cases: Vec<(&str, Vec<u8>, Counter)> = vec![
        ("bad preamble", b"GET / HTTP/1.1\r\n".to_vec(), |c| {
            c.bad_preamble
        }),
        ("oversized", with_preamble(&u32::MAX.to_le_bytes()), |c| {
            c.oversized
        }),
        ("empty", with_preamble(&0_u32.to_le_bytes()), |c| c.empty),
        ("truncated", with_preamble(&good), |c| c.truncated),
        ("invalid json", with_preamble(&frame(b"not json")), |c| {
            c.invalid
        }),
        (
            "wrong schema",
            with_preamble(&frame(other_version.as_bytes())),
            |c| c.invalid,
        ),
    ];
    for (name, bytes, counter) in cases {
        let setup = start();
        let mut stream = connect(&setup.path);
        stream.write_all(&bytes).unwrap();
        // The end of the stream is what turns a partial frame into a truncated one.
        stream.shutdown(Shutdown::Write).unwrap();
        assert_closed_by_server(&mut stream);
        let counts = wait_for(&setup.listener, |c| counter(c) == 1);
        assert_eq!(counts.faults(), 1, "{name}: {counts:?}");
        assert_eq!(counts.events, 0, "{name}");
        assert!(setup.events.try_recv().is_none(), "{name}");
    }
}

#[test]
fn a_bad_frame_after_good_ones_keeps_the_good_ones() {
    let setup = start();
    let mut stream = connect(&setup.path);
    stream.write_all(&PREAMBLE).unwrap();
    stream
        .write_all(&framing::encode_frame(&event(1)).unwrap())
        .unwrap();
    stream.write_all(&frame(b"{}")).unwrap();
    assert_closed_by_server(&mut stream);
    assert_eq!(received(&setup.events).target(), event(1).target());
    let counts = wait_for(&setup.listener, |c| c.invalid == 1);
    assert_eq!(counts.events, 1);
}

#[cfg(unix)]
#[test]
fn a_peer_with_another_uid_is_refused_before_anything_is_read() {
    let setup = start_as(my_uid().wrapping_add(1));
    let mut stream = connect(&setup.path);
    // Writing may already fail: the server may have closed the connection.
    let _ = stream.write_all(&PREAMBLE);
    let _ = stream.write_all(&framing::encode_frame(&event(1)).unwrap());
    assert_closed_by_server(&mut stream);
    let counts = wait_for(&setup.listener, |c| c.refused_peer == 1);
    assert_eq!((counts.accepted, counts.events), (0, 0), "{counts:?}");
    assert!(setup.events.try_recv().is_none());
}

#[test]
fn connections_beyond_the_cap_are_refused_until_one_closes() {
    let setup = start();
    let mut open: Vec<UnixStream> = (0..MAX_CONNECTIONS)
        .map(|_| {
            let mut stream = connect(&setup.path);
            stream.write_all(&PREAMBLE).unwrap();
            stream
        })
        .collect();
    wait_for(&setup.listener, |c| c.accepted == MAX_CONNECTIONS as u64);

    let mut extra = connect(&setup.path);
    assert_closed_by_server(&mut extra);
    wait_for(&setup.listener, |c| c.refused_busy == 1);

    drop(open.pop());
    wait_for(&setup.listener, |c| c.closed_clean == 1);
    let mut again = connect(&setup.path);
    again.write_all(&PREAMBLE).unwrap();
    again
        .write_all(&framing::encode_frame(&event(7)).unwrap())
        .unwrap();
    assert_eq!(received(&setup.events).target(), event(7).target());
}

#[cfg(unix)]
#[test]
fn the_directory_is_created_0750_and_the_socket_is_0660_then_removed() {
    let setup = start();
    let dir = setup.path.parent().unwrap();
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(dir), 0o750);
    assert!(fs::metadata(&setup.path).unwrap().file_type().is_socket());
    assert_eq!(mode(&setup.path), 0o660);
    let path = setup.path.clone();
    setup.listener.stop();
    assert!(!path.exists());
}

#[cfg(unix)]
#[test]
fn an_existing_directory_open_to_others_is_refused_and_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    for mode in [0o777, 0o770, 0o755, 0o751] {
        let dir = tmp.path().join(format!("run-{mode:o}"));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
        let result = Listener::start(
            &dir.join("sensor.sock"),
            my_uid(),
            bus().0,
            Memories::default(),
        );
        assert!(
            matches!(result, Err(ListenerError::DirectoryTooOpen { .. })),
            "{mode:o}"
        );
        let after = fs::metadata(&dir).unwrap().permissions().mode() & 0o7777;
        assert_eq!(after, mode, "an existing directory's mode is never changed");
    }
    // Tighter than 0750 is fine.
    let dir = tmp.path().join("run-700");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    Listener::start(
        &dir.join("sensor.sock"),
        my_uid(),
        bus().0,
        Memories::default(),
    )
    .unwrap()
    .stop();
}

#[cfg(unix)]
#[test]
fn a_symlink_in_place_of_the_directory_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real");
    fs::create_dir(&real).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o750)).unwrap();
    let link = tmp.path().join("run");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let result = Listener::start(
        &link.join("sensor.sock"),
        my_uid(),
        bus().0,
        Memories::default(),
    );
    assert!(matches!(result, Err(ListenerError::NotADirectory(_))));
}

#[cfg(windows)]
#[test]
fn a_directory_where_others_can_put_a_file_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    tw_os::access::make_private(tmp.path()).unwrap();
    let dir = tmp.path().join("run");
    fs::create_dir(&dir).unwrap();
    let icacls = |args: &[&str]| {
        let done = std::process::Command::new("icacls")
            .arg(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(done.status.success());
    };
    // What every folder of ProgramData has.
    icacls(&["/grant", "*S-1-5-32-545:(CI)(WD,AD,WEA,WA)"]);
    let result = Listener::start(
        &dir.join("sensor.sock"),
        my_uid(),
        bus().0,
        Memories::default(),
    );
    assert!(
        matches!(&result, Err(ListenerError::DirectoryNotPrivate { who, .. }) if who == "S-1-5-32-545"),
        "{result:?}"
    );
    // Those who may only write to the socket were chosen.
    icacls(&["/remove", "*S-1-5-32-545"]);
    icacls(&["/grant", "*S-1-5-32-545:(OI)(IO)(W)"]);
    Listener::start(
        &dir.join("sensor.sock"),
        my_uid(),
        bus().0,
        Memories::default(),
    )
    .unwrap()
    .stop();
}

#[test]
fn a_stale_socket_is_replaced() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("sensor.sock");
    close_to_others(tmp.path());
    // A crashed tw-core leaves its socket file behind; nobody listens on it.
    drop(UnixListener::bind(&path).unwrap());
    assert!(path.exists());
    let listener = Listener::start(&path, my_uid(), bus().0, Memories::default()).unwrap();
    let mut stream = connect(&path);
    stream.write_all(&PREAMBLE).unwrap();
    drop(stream);
    wait_for(&listener, |c| c.accepted == 1);
}

#[test]
fn a_live_socket_or_another_file_is_never_replaced() {
    let setup = start();
    let second = Listener::start(&setup.path, my_uid(), bus().0, Memories::default());
    assert!(matches!(second, Err(ListenerError::AlreadyRunning(_))));
    // The first one still works.
    let mut stream = connect(&setup.path);
    stream.write_all(&PREAMBLE).unwrap();
    stream
        .write_all(&framing::encode_frame(&event(3)).unwrap())
        .unwrap();
    assert_eq!(received(&setup.events).target(), event(3).target());

    let file = setup.path.with_file_name("not-a-socket");
    fs::write(&file, "keep me").unwrap();
    let result = Listener::start(&file, my_uid(), bus().0, Memories::default());
    assert!(matches!(result, Err(ListenerError::NotASocket(_))));
    assert_eq!(fs::read_to_string(&file).unwrap(), "keep me");
}

#[test]
fn stop_closes_open_connections_promptly() {
    let setup = start();
    let mut stream = connect(&setup.path);
    stream.write_all(&PREAMBLE).unwrap();
    wait_for(&setup.listener, |c| c.accepted == 1);
    // On another thread, so a stop that hangs fails the test instead of hanging it.
    let (done, stopped) = std::sync::mpsc::channel();
    let listener = setup.listener;
    std::thread::spawn(move || {
        listener.stop();
        let _ = done.send(());
    });
    assert!(
        stopped.recv_timeout(Duration::from_secs(2)).is_ok(),
        "stop did not close the open connection"
    );
    assert_closed_by_server(&mut stream);
}

/// Waits until `count` sensors are listed: a connection's thread lists it just after it is
/// counted as accepted.
fn wait_for_sensors(listener: &Listener, count: usize) {
    let deadline = Instant::now() + PATIENCE;
    while listener.sensors().len() != count {
        assert!(
            Instant::now() < deadline,
            "{} sensors listed, expected {count}",
            listener.sensors().len()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn open_sensor_connections_are_listed_with_their_pid_and_start() {
    let setup = start();
    assert!(setup.listener.sensors().is_empty());
    let before = Timestamp::now();
    let mut first = connect(&setup.path);
    first.write_all(&PREAMBLE).unwrap();
    wait_for_sensors(&setup.listener, 1);
    let mut second = connect(&setup.path);
    second.write_all(&PREAMBLE).unwrap();
    wait_for_sensors(&setup.listener, 2);
    let after = Timestamp::now();

    let sensors = setup.listener.sensors();
    assert_eq!(sensors.len(), 2);
    for sensor in &sensors {
        // Windows does not say who connects (ADR 0031), and no heartbeat came.
        let pid = if cfg!(windows) { 0 } else { std::process::id() };
        assert_eq!(sensor.pid, pid);
        assert!(before <= sensor.since && sensor.since <= after);
    }
    assert!(sensors[0].since <= sensors[1].since, "oldest first");

    first.shutdown(Shutdown::Both).unwrap();
    wait_for(&setup.listener, |c| c.closed_clean == 1);
    wait_for_sensors(&setup.listener, 1);
    drop(second);
    let counts = setup.listener.stop();
    assert_eq!(counts.accepted, 2);
}

#[test]
fn stop_stops_listening_before_it_closes_connections() {
    let Setup {
        _dir: dir,
        path,
        listener,
        events: _events,
    } = start();
    let mut stream = connect(&path);
    stream.write_all(&PREAMBLE).unwrap();
    wait_for(&listener, |c| c.accepted == 1);

    let stopping = std::thread::spawn(move || listener.stop());
    assert_closed_by_server(&mut stream);
    // A sensor reconnects as soon as its connection closes: by then there must be nothing
    // left to reach, or the kernel would queue it on a socket nobody will ever accept from.
    assert!(!path.exists(), "the socket file outlived the connections");
    assert!(UnixStream::connect(&path).is_err());
    stopping.join().unwrap();
    drop(dir);
}

/// Runs `listener.stop()` on a helper thread, so a stop that hangs fails the test instead of
/// blocking it.
fn stop_within(listener: Listener, limit: Duration) -> ListenerCounts {
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(listener.stop()));
    finished
        .recv_timeout(limit)
        .unwrap_or_else(|_| panic!("stop did not return within {limit:?}"))
}

#[test]
fn a_peer_that_never_closes_its_side_cannot_hold_up_stop() {
    let Setup {
        _dir: dir,
        path,
        listener,
        events: _events,
    } = start();
    let mut stream = connect(&path);
    stream.write_all(&PREAMBLE).unwrap();
    for n in 0..3 {
        stream
            .write_all(&framing::encode_frame(&event(n)).unwrap())
            .unwrap();
    }
    // Half of a fourth frame, and the stream stays open: no end of file ever comes.
    let fourth = framing::encode_frame(&event(3)).unwrap();
    stream.write_all(&fourth[..fourth.len() / 2]).unwrap();
    wait_for(&listener, |c| c.events == 3);

    let started = Instant::now();
    let counts = stop_within(listener, DRAIN_DEADLINE + PATIENCE);
    assert!(started.elapsed() < DRAIN_DEADLINE + Duration::from_secs(1));
    assert_eq!((counts.events, counts.truncated), (3, 1), "{counts:?}");
    drop(stream);
    drop(dir);
}

// On Windows a peer must look before it writes, as tw-sensor does: see the test across a restart, below.
#[cfg(unix)]
#[test]
fn every_frame_written_before_stop_is_published() {
    let Setup {
        _dir: dir,
        path,
        listener,
        events: _events,
    } = start();
    let mut stream = connect(&path);
    stream.write_all(&PREAMBLE).unwrap();
    // Writes as fast as it can, so frames are waiting unread when tw-core stops.
    let writer = std::thread::spawn(move || {
        let mut written = 0_u64;
        while stream
            .write_all(&framing::encode_frame(&event(written as usize)).unwrap())
            .is_ok()
        {
            written += 1;
        }
        written
    });
    wait_for(&listener, |c| c.events >= 200);
    let counts = stop_within(listener, DRAIN_DEADLINE + PATIENCE);
    let written = writer.join().unwrap();

    // A write that succeeded is in tw-core's buffer: it is read and published, never dropped.
    assert_eq!(counts.events, written, "{counts:?}");
    assert!(
        counts.truncated <= 1,
        "only the frame being written can be cut"
    );
    assert_eq!(counts.cut_at_shutdown, 0);
    drop(dir);
}

/// The counter carried in a test event's argv.
fn counter(event: &Event) -> usize {
    let Some(Target::Process(target)) = event.target() else {
        panic!("a test event targets a process");
    };
    target.argv.args()[1].as_str().parse().unwrap()
}

/// A listener on `path` whose subscriber can hold every event of a test.
fn start_at(path: &Path) -> (Listener, Subscriber<Event>) {
    let mut builder = EventBus::builder();
    let events = builder.subscribe("test", NonZeroUsize::new(1 << 20).unwrap());
    let listener = Listener::start(path, my_uid(), builder.build(), Memories::default()).unwrap();
    (listener, events)
}

fn drain(events: &Subscriber<Event>) -> Vec<usize> {
    std::iter::from_fn(|| events.try_recv())
        .map(|event| counter(&event))
        .collect()
}

#[test]
fn across_a_restart_every_event_the_sensor_enqueued_arrives_exactly_once() {
    use tw_sensor::client::{Client, ClientConfig};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run").join("sensor.sock");
    let (first, first_events) = start_at(&path);
    let mut config = ClientConfig::new(path.clone());
    config.backoff_min = Duration::from_millis(5);
    config.backoff_max = Duration::from_millis(20);
    let client = Client::start(config).unwrap();

    // Sends as fast as the queue takes them, so a frame is being written when tw-core stops
    // and others wait unread in its buffer. Records which events the queue accepted.
    let sender = client.sender();
    let running = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let keep_going = Arc::clone(&running);
    let producer = std::thread::spawn(move || {
        let mut enqueued = Vec::new();
        let mut n = 0;
        while keep_going.load(std::sync::atomic::Ordering::Relaxed) {
            if sender.send(&event(n)) {
                enqueued.push(n);
            } else {
                std::thread::yield_now();
            }
            n += 1;
        }
        enqueued
    });

    wait_for(&first, |c| c.events >= 500);
    let first_counts = stop_within(first, DRAIN_DEADLINE + PATIENCE);
    let (second, second_events) = start_at(&path);
    wait_for(&second, |c| c.events >= 500);
    running.store(false, std::sync::atomic::Ordering::Relaxed);
    let enqueued = producer.join().unwrap();
    let deadline = Instant::now() + PATIENCE;
    while client.stats().queued() > 0 {
        assert!(Instant::now() < deadline, "stuck: {:?}", client.stats());
        std::thread::sleep(Duration::from_millis(5));
    }
    let stats = client.stop();
    let second_counts = stop_within(second, DRAIN_DEADLINE + PATIENCE);

    let mut received = drain(&first_events);
    received.extend(drain(&second_events));
    assert_eq!(stats.lost, 0, "{stats:?}");
    assert_eq!(stats.connects, 2, "{stats:?}");
    assert_eq!(
        first_counts.cut_at_shutdown + second_counts.cut_at_shutdown,
        0
    );
    assert_eq!(received.len(), enqueued.len(), "{stats:?}");
    assert!(
        received == enqueued,
        "an event is missing, repeated or out of order"
    );
}
