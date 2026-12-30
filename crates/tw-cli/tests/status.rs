//! `tracewarden status`, end to end: the real binary against a real tw-core daemon fed by a
//! real sensor client, and every way of failing to reach it. Everything runs in a temporary
//! directory, without root.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use tw_api::Status;
use tw_core::config::CoreConfig;
use tw_core::daemon::Daemon;
use tw_os::net::UnixListener;
use tw_sensor::client::{Client, ClientConfig};
use tw_sensor::heartbeat::Heartbeat;

const PATIENCE: Duration = Duration::from_secs(10);

fn tracewarden(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tracewarden"))
        .args(args)
        .output()
        .unwrap()
}

fn status_of(socket: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["status", "--socket", socket.to_str().unwrap()];
    args.extend_from_slice(extra);
    tracewarden(&args)
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

/// Asserts a failure with exit code 1, one clear line on stderr containing `expected`, and
/// nothing on stdout.
fn assert_fails_with(output: &Output, expected: &str) {
    let err = stderr(output);
    assert_eq!(output.status.code(), Some(1), "stderr: {err}");
    assert!(err.contains(expected), "expected {expected:?} in: {err}");
    assert!(output.stdout.is_empty(), "stdout: {}", stdout(output));
    assert!(!err.chars().any(|c| c.is_control() && c != '\n'), "{err:?}");
}

fn my_group() -> String {
    #[cfg(windows)]
    return "not used".to_owned();
    #[cfg(unix)]
    nix::unistd::Group::from_gid(nix::unistd::getegid())
        .unwrap()
        .expect("the test user's primary group has a name")
        .name
}

struct Running {
    _dir: tempfile::TempDir,
    sensor_socket: PathBuf,
    api_socket: PathBuf,
    daemon: Daemon,
}

fn start_daemon(api_group: &str) -> Running {
    let dir = tempfile::tempdir().unwrap();
    let sensor_socket = dir.path().join("run").join("sensor.sock");
    let mut config = CoreConfig::new(
        sensor_socket.clone(),
        if cfg!(windows) { 0 } else { tw_os::user_id() },
        dir.path().join("journal"),
    );
    config.api.group = api_group.to_owned();
    // A rules folder that does not exist: one TW-SELF-009 alert in the journal, on any machine.
    config.rules.dir = dir.path().join("rules");
    let api_socket = config.api.socket.clone();
    let daemon = Daemon::start(&config).unwrap();
    Running {
        _dir: dir,
        sensor_socket,
        api_socket,
        daemon,
    }
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn status_prints_the_right_counters_after_a_few_heartbeats() {
    let running = start_daemon(&my_group());
    let mut client_config = ClientConfig::new(running.sensor_socket.clone());
    client_config.backoff_min = Duration::from_millis(10);
    let client = Client::start(client_config).unwrap();
    let beating = Heartbeat::for_this_process()
        .unwrap()
        .spawn(client.sender(), Duration::from_millis(20))
        .unwrap();
    wait_until("five heartbeats", || client.stats().sent >= 5);
    beating.stop();
    // Every heartbeat sent is published and written before we ask, after the alert about the
    // missing rules folder.
    let sent = client.stats().sent;
    let head = sent + 1;
    wait_until("the journal to catch up", || {
        running.daemon.status().journal.head.map(|head| head.seq) == Some(head)
    });

    let output = status_of(&running.api_socket, &["--json"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let status: Status = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(status.version, tw_os::VERSION);
    assert_eq!(status.sensor.connections.len(), 1);
    // The kernel says it on Linux, and the first heartbeat on Windows, which does not say who connects (ADR 0031).
    let pid = std::process::id();
    assert_eq!(status.sensor.connections[0].pid, pid);
    assert_eq!(status.listener.accepted, 1);
    assert_eq!(status.listener.events, sent);
    assert_eq!(status.bus.published, sent);
    assert_eq!(status.bus.subscribers[0].delivered, sent);
    assert_eq!(status.bus.dropped, 0);
    assert_eq!(status.journal.head.as_ref().unwrap().seq, head);
    assert_eq!(status.journal.segments, 1);

    let output = status_of(&running.api_socket, &[]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains(&format!("connected: pid {pid}")), "{text}");
    assert!(
        // Delivered to storage and to the engine.
        text.contains(&format!(
            "{sent} published, {} delivered, 0 dropped",
            2 * sent
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!("1 accepted, 0 refused, {sent} events, 0 faults")),
        "{text}"
    );
    // The missing rules folder, in the rules and as an alert.
    let root = if cfg!(windows) { "C:" } else { "/" };
    assert!(
        text.contains(&format!(
            "rules     0 loaded, 1 refused\n            refused {root}"
        )),
        "{text}"
    );
    assert!(
        text.contains("alerts    1 written, 0 pending, 0 lost\n            #"),
        "{text}"
    );
    assert!(text.contains(" high TW-SELF-009 "), "{text}");
    assert!(
        text.ends_with("rules loaded: 0, files refused: 1\n"),
        "{text}"
    );
    assert!(text.contains(&format!("head #{head} ")), "{text}");
    assert!(text.contains("last open: clean"), "{text}");

    client.stop();
    let _ = running.daemon.shutdown();
}

#[test]
fn status_says_when_tw_core_is_not_running() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("api.sock");
    assert_fails_with(&status_of(&missing, &[]), "tw-core is not running");
    assert_fails_with(&status_of(&missing, &["--json"]), "tw-core is not running");

    // A socket left behind by a crash: nobody listens on it any more.
    drop(UnixListener::bind(&missing).unwrap());
    assert_fails_with(&status_of(&missing, &[]), "tw-core is not running");
}

#[cfg(unix)]
#[test]
fn status_says_why_the_api_is_disabled() {
    let running = start_daemon("tw-test-no-such-group");
    let output = status_of(&running.api_socket, &[]);
    assert_fails_with(&output, "local API is disabled");
    assert_fails_with(&output, "tw-test-no-such-group");

    // The file of a tw-core that crashed: the same text, and nobody holds it.
    let marker = tw_api::disabled_marker(&running.api_socket);
    let reason = std::fs::read(&marker).unwrap();
    let _ = running.daemon.shutdown();
    std::fs::write(&marker, reason).unwrap();
    let output = status_of(&running.api_socket, &[]);
    assert_fails_with(&output, "tw-core is not running");
}

#[test]
fn status_says_when_tw_core_refuses_the_request() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("api.sock");
    let listener = UnixListener::bind(&path).unwrap();
    // As tw-core does with a peer outside its group: close without answering.
    let server = std::thread::spawn(move || drop(listener.accept().unwrap()));
    assert_fails_with(&status_of(&path, &[]), "tw-core refused the request");
    server.join().unwrap();
}

#[cfg(unix)]
#[test]
fn status_says_when_the_socket_is_not_ours_to_use() {
    if nix::unistd::geteuid().is_root() {
        eprintln!("skipped: root ignores file modes");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("api.sock");
    let _listener = UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    assert_fails_with(&status_of(&path, &[]), "permission denied");
}

#[test]
fn status_gives_up_when_tw_core_does_not_answer() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("api.sock");
    let listener = UnixListener::bind(&path).unwrap();
    // Accepts, reads what comes, never answers, until the client gives up.
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut sink = Vec::new();
        let _ = stream.read_to_end(&mut sink);
    });
    let started = Instant::now();
    assert_fails_with(&status_of(&path, &[]), "did not answer");
    assert!(started.elapsed() < PATIENCE);
    server.join().unwrap();
}

#[test]
fn usage_errors_exit_with_2() {
    for args in [
        &["status", "--bogus"][..],
        &["status", "--socket"],
        &["status", "extra"],
    ] {
        assert_eq!(tracewarden(args).status.code(), Some(2), "{args:?}");
    }
    assert!(tracewarden(&["status", "--help"]).status.success());
}
