//! The journald source, with a script in place of `journalctl` and a plain `UnixListener` in place
//! of tw-core.

#![cfg(unix)] // A source of Linux.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::fs;
use std::io::BufReader;
use std::os::unix::fs::symlink;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tw_schema::{Body, Event, RawText, framing};
use tw_sensor::client::{Client, ClientConfig};
use tw_sensor::journald::{ACTION, Journald, JournaldConfig, SOURCE};
use tw_sensor::store::Store;

const PATIENCE: Duration = Duration::from_secs(10);

/// A directory with a fake `journalctl`, the socket and the state directory.
struct Bench {
    dir: tempfile::TempDir,
}

impl Bench {
    fn new() -> Self {
        let bench = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        // A link, not a copy: a file being written cannot be run.
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/journalctl");
        symlink(script, bench.path("journalctl")).unwrap();
        bench
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// What the fake `journalctl` writes: `probe`, or `follow.N` for its Nth run.
    fn write(&self, name: &str, lines: &[String]) {
        let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
        // Whole at once: the script may be reading.
        fs::write(self.path("tmp"), text).unwrap();
        fs::rename(self.path("tmp"), self.path(name)).unwrap();
    }

    fn client(&self) -> Client {
        let mut config = ClientConfig::new(self.path("sock"));
        config.backoff_min = Duration::from_millis(10);
        config.backoff_max = Duration::from_millis(50);
        Client::start(config).unwrap()
    }

    fn start(&self, client: &Client) -> Journald {
        let mut config = JournaldConfig::default();
        config.program = self.path("journalctl");
        config.restart_min = Duration::from_millis(20);
        config.restart_max = Duration::from_millis(100);
        let store = Store::open(&self.path("state")).unwrap();
        Journald::start(config, store, client.sender()).unwrap()
    }

    fn accept(&self, listener: &UnixListener) -> BufReader<UnixStream> {
        let (stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        let mut reader = BufReader::new(stream);
        framing::read_preamble(&mut reader).unwrap();
        reader
    }

    /// The arguments of every call so far.
    fn calls(&self) -> Vec<Vec<String>> {
        let text = fs::read_to_string(self.path("calls")).unwrap_or_default();
        text.split_terminator("\n\n")
            .map(|call| call.lines().map(str::to_owned).collect())
            .collect()
    }

    /// The arguments of the calls that follow the journal.
    fn follows(&self) -> Vec<Vec<String>> {
        let mut calls = self.calls();
        calls.retain(|call| call.iter().any(|arg| arg == "--follow"));
        calls
    }

    fn cursor(&self) -> Option<String> {
        fs::read_to_string(self.path("state/cursor")).ok()
    }
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < deadline, "never happened: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn record(cursor: &str) -> String {
    format!(r#"{{"MESSAGE":"message of {cursor}","__CURSOR":"{cursor}","_PID":"1"}}"#)
}

fn next_event(conn: &mut BufReader<UnixStream>) -> Event {
    framing::read_frame(conn).unwrap().unwrap()
}

/// The record in the next event.
fn next_record(conn: &mut BufReader<UnixStream>) -> String {
    let event = next_event(conn);
    match &event.body {
        Body::Log(log) => {
            assert_eq!(log.original_bytes(), None);
            log.record().as_str().unwrap().to_owned()
        }
        other => panic!("not a log event: {other:?}"),
    }
}

fn cursor_args(call: &[String]) -> Vec<&str> {
    let args = call.iter().map(String::as_str);
    args.filter(|arg| arg.contains("cursor")).collect()
}

#[test]
fn the_first_run_starts_at_the_end_and_the_next_one_where_it_stopped() {
    let bench = Bench::new();
    let listener = UnixListener::bind(bench.path("sock")).unwrap();
    bench.write("probe", &[record("end")]);
    // The record at the cursor comes first: it is not new.
    bench.write("follow.1", &["end", "a", "b"].map(record));
    let client = bench.client();
    let source = bench.start(&client);
    let mut conn = bench.accept(&listener);

    let event = next_event(&mut conn);
    assert_eq!(event.source.as_str(), SOURCE);
    assert_eq!(event.action.as_str(), ACTION);
    assert!(event.actor().is_none() && event.caused_by.is_none());
    let Body::Log(log) = &event.body else {
        panic!("not a log event: {event:?}");
    };
    assert_eq!(log.record().as_str(), Some(record("a").as_str()));
    assert_eq!(next_record(&mut conn), record("b"));

    let calls = bench.calls();
    assert_eq!(calls.len(), 2, "{calls:?}");
    let probe = [
        "--quiet",
        "--no-pager",
        "--output=json",
        "--lines=1",
        "--output-fields=_PID",
    ];
    assert_eq!(calls[0], probe);
    let follow = [
        "--quiet",
        "--no-pager",
        "--output=json",
        "--follow",
        "--lines=all",
        "--output-fields=MESSAGE,_EXE,_PID,_UID,_TRANSPORT",
        "--cursor=end",
        "_TRANSPORT=syslog",
        "_EXE=/usr/sbin/sshd",
    ];
    assert_eq!(calls[1][..follow.len()], follow);
    assert!(calls[1].contains(&"_EXE=/usr/bin/sudo".to_owned()));
    // Nothing of this process's environment, which cargo fills.
    let env = fs::read_to_string(bench.path("env")).unwrap();
    assert!(!env.contains("CARGO"), "{env}");

    source.stop();
    assert_eq!(bench.cursor().as_deref(), Some("b"));

    // The second run. The record at the cursor is filtered out or gone: the first one is new.
    bench.write("probe", &[record("whatever")]);
    bench.write("follow.2", &["c", "d"].map(record));
    let source = bench.start(&client);
    assert_eq!(next_record(&mut conn), record("c"));
    assert_eq!(next_record(&mut conn), record("d"));
    let calls = bench.calls();
    assert_eq!(cursor_args(&calls[2]), ["--cursor=b"], "the probe");
    assert_eq!(cursor_args(&calls[3]), ["--cursor=b"]);
    source.stop();
    assert_eq!(bench.cursor().as_deref(), Some("d"));
    let stats = client.stop();
    assert_eq!((stats.sent, stats.dropped, stats.lost), (4, 0, 0));
}

#[test]
fn the_first_place_is_written_down_before_any_record() {
    let bench = Bench::new();
    bench.write("probe", &[record("end")]);
    let client = bench.client();
    let source = bench.start(&client);
    wait_until("the cursor is written", || {
        bench.cursor().as_deref() == Some("end")
    });
    source.stop();
}

#[test]
fn a_journal_that_ends_before_the_cursor_is_read_from_its_start() {
    let bench = Bench::new();
    let listener = UnixListener::bind(bench.path("sock")).unwrap();
    let client = bench.client();
    // First an empty journal: everything in it from now on is new.
    bench.write("probe", &[]);
    bench.write("follow.1", &[record("later")]);
    let source = bench.start(&client);
    let mut conn = bench.accept(&listener);
    assert_eq!(next_record(&mut conn), record("later"));
    source.stop();
    assert_eq!(bench.cursor().as_deref(), Some("later"));

    // Then a new journal whose clock is behind: nothing from the cursor on.
    bench.write("follow.2", &["early", "earlier"].map(record));
    let source = bench.start(&client);
    assert_eq!(next_record(&mut conn), record("early"));
    assert_eq!(next_record(&mut conn), record("earlier"));
    let calls = bench.calls();
    assert_eq!(cursor_args(&calls[2]), ["--cursor=later"], "the probe");
    for follow in bench.follows() {
        assert!(cursor_args(&follow).is_empty(), "{follow:?}");
    }
    source.stop();
    assert_eq!(bench.cursor().as_deref(), Some("earlier"));
}

#[test]
fn a_journalctl_that_fails_is_not_an_empty_journal() {
    let bench = Bench::new();
    let listener = UnixListener::bind(bench.path("sock")).unwrap();
    let client = bench.client();
    // No `probe`: it fails, again and again.
    bench.write("follow.1", &[record("a")]);
    let source = bench.start(&client);
    wait_until("it is tried again", || bench.calls().len() >= 3);
    assert_eq!(bench.follows().len(), 0, "read from the start");
    assert_eq!(bench.cursor(), None);

    bench.write("probe", &[record("end")]);
    let mut conn = bench.accept(&listener);
    assert_eq!(next_record(&mut conn), record("a"));
    source.stop();
}

#[test]
fn a_journalctl_that_stops_is_started_again_after_the_last_record_read() {
    let bench = Bench::new();
    let listener = UnixListener::bind(bench.path("sock")).unwrap();
    bench.write("probe", &[record("end")]);
    bench.write("follow.1", &["a", "b"].map(record));
    bench.write("ends.1", &[]);
    bench.write("follow.2", &["b", "c"].map(record));
    let client = bench.client();
    let source = bench.start(&client);
    let mut conn = bench.accept(&listener);
    for name in ["a", "b", "c"] {
        assert_eq!(next_record(&mut conn), record(name));
    }
    assert_eq!(cursor_args(&bench.follows()[1]), ["--cursor=b"]);
    source.stop();
    assert_eq!(client.stop().sent, 3, "none twice");
}

#[test]
fn while_tw_core_is_away_the_journal_waits_and_nothing_is_dropped() {
    let bench = Bench::new();
    let names: Vec<String> = (0..3000).map(|n| format!("r{n}")).collect();
    let records: Vec<String> = names.iter().map(|name| record(name)).collect();
    bench.write("probe", &[record("end")]);
    bench.write("follow.1", &records);
    let client = bench.client();
    let source = bench.start(&client);
    wait_until("its share of the queue is full", || {
        client.stats().enqueued == 256
    });
    std::thread::sleep(Duration::from_millis(100));
    let stats = client.stats();
    assert_eq!((stats.enqueued, stats.dropped), (256, 0), "{stats:?}");
    assert_eq!(bench.cursor().as_deref(), Some("end"), "none was sent");

    let listener = UnixListener::bind(bench.path("sock")).unwrap();
    let mut conn = bench.accept(&listener);
    for expected in &records {
        assert_eq!(&next_record(&mut conn), expected);
    }
    wait_until("the cursor is written while running", || {
        bench.cursor().as_deref() == Some("r2999")
    });
    source.stop();
    let stats = client.stop();
    assert_eq!((stats.sent, stats.dropped), (3000, 0), "{stats:?}");
}

#[test]
fn stopping_without_tw_core_is_prompt_and_keeps_what_was_not_sent() {
    let bench = Bench::new();
    let records: Vec<String> = (0..1000).map(|n| record(&format!("r{n}"))).collect();
    bench.write("probe", &[record("end")]);
    bench.write("follow.1", &records);
    let client = bench.client();
    let source = bench.start(&client);
    wait_until("the source is waiting", || client.stats().enqueued == 256);
    wait_until("journalctl runs", || bench.path("pid").exists());
    let pid = fs::read_to_string(bench.path("pid")).unwrap();
    let running = Path::new("/proc").join(pid.trim());
    assert!(running.exists());

    let before = Instant::now();
    source.stop();
    assert!(before.elapsed() < Duration::from_secs(3));
    assert!(!running.exists(), "journalctl outlived the source");
    assert_eq!(bench.cursor().as_deref(), Some("end"), "all to read again");
}

#[test]
fn a_line_that_is_no_record_is_left_to_tw_core_and_one_too_long_is_skipped() {
    let bench = Bench::new();
    let listener = UnixListener::bind(bench.path("sock")).unwrap();
    bench.write("probe", &[record("end")]);
    let long = record(&"x".repeat(RawText::MAX_LEN));
    let no_record = "-- something else --".to_owned();
    bench.write(
        "follow.1",
        &[record("a"), long, no_record.clone(), String::new()],
    );
    let client = bench.client();
    let source = bench.start(&client);
    let mut conn = bench.accept(&listener);
    assert_eq!(next_record(&mut conn), record("a"));
    assert_eq!(next_record(&mut conn), no_record);
    source.stop();
    assert_eq!(bench.cursor().as_deref(), Some("a"));
    assert_eq!(client.stop().sent, 2);
}
