//! The web source, on a folder that looks like a machine, with a plain `UnixListener` in place of
//! tw-core.

#![cfg(unix)] // A source of Linux.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Write as _};
use std::os::unix::fs::symlink;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use tw_schema::{Body, framing};
use tw_sensor::client::{Client, ClientConfig};
use tw_sensor::store::Store;
use tw_sensor::web::{SOURCE, Web, WebConfig};

const PATIENCE: Duration = Duration::from_secs(10);
const INTERVAL: Duration = Duration::from_millis(10);

const LOG: &str = "/var/log/nginx/access.log";

/// A machine with a web log, and the end of the sensor's connection.
struct Bench {
    dir: tempfile::TempDir,
    listener: UnixListener,
}

impl Bench {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("sock")).unwrap();
        let bench = Self { dir, listener };
        bench.add(LOG, "before\n");
        bench
    }

    fn path(&self, path: &str) -> PathBuf {
        let root = self.dir.path().join("root");
        root.join(path.trim_start_matches('/'))
    }

    /// Adds `text` at the end of a log, as a web server does; returns the open file.
    fn add(&self, path: &str, text: impl AsRef<[u8]>) -> File {
        let path = self.path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        file.write_all(text.as_ref()).unwrap();
        file
    }

    fn rename(&self, from: &str, to: &str) {
        fs::rename(self.path(from), self.path(to)).unwrap();
    }

    fn client(&self) -> Client {
        let mut config = ClientConfig::new(self.dir.path().join("sock"));
        config.backoff_min = Duration::from_millis(10);
        config.backoff_max = Duration::from_millis(50);
        Client::start(config).unwrap()
    }

    fn config(&self) -> WebConfig {
        let mut config = WebConfig::default();
        config.root = self.dir.path().join("root");
        config.interval = INTERVAL;
        config.search_interval = INTERVAL;
        config.linger = Duration::from_millis(200);
        config
    }

    /// What is on disk of how far the logs were read.
    fn places(&self) -> serde_json::Value {
        let bytes = fs::read(self.dir.path().join("state/web")).unwrap_or_default();
        serde_json::from_slice(&bytes).unwrap_or_default()
    }

    fn start_with(&self, client: &Client, config: WebConfig) -> Web {
        let store = Store::open(&self.dir.path().join("state")).unwrap();
        let web = Web::start(config, store, client.sender()).unwrap();
        wait_until("the places are kept", || self.places()["logs"].is_object());
        web
    }

    fn start(&self, client: &Client) -> Web {
        self.start_with(client, self.config())
    }

    fn accept(&self) -> Conn {
        let (stream, _) = self.listener.accept().unwrap();
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        let mut reader = BufReader::new(stream);
        framing::read_preamble(&mut reader).unwrap();
        Conn(reader)
    }
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < deadline, "never happened: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

struct Conn(BufReader<UnixStream>);

impl Conn {
    /// The next block: the log it is from, and its lines.
    fn next(&mut self) -> (String, Vec<u8>) {
        let event = framing::read_frame(&mut self.0).unwrap().unwrap();
        assert_eq!(event.source.as_str(), SOURCE);
        match &event.body {
            Body::Log(record) => {
                assert_eq!(record.original_bytes(), None);
                (
                    record.log().unwrap().as_str().to_owned(),
                    record.record().as_bytes().to_vec(),
                )
            }
            other => panic!("not a log: {other:?}"),
        }
    }

    /// The next lines are these, all from `log`, in as many blocks as it takes.
    #[track_caller]
    fn expect(&mut self, log: &str, lines: impl AsRef<[u8]>) {
        let expected = lines.as_ref();
        let mut found = Vec::new();
        while found.len() < expected.len() {
            let (from, more) = self.next();
            assert_eq!(from, log);
            assert!(more.ends_with(b"\n") || more.len() == 48 * 1024);
            found.extend(more);
        }
        assert!(
            found == expected,
            "{:?}\ninstead of\n{:?}",
            String::from_utf8_lossy(&found[..found.len().min(300)]),
            String::from_utf8_lossy(&expected[..expected.len().min(300)])
        );
    }
}

#[test]
fn what_is_added_is_sent_and_nothing_from_before() {
    let bench = Bench::new();
    let client = bench.client();
    let web = bench.start(&client);
    let mut conn = bench.accept();
    bench.add(LOG, "one\ntwo\n");
    conn.expect(LOG, "one\ntwo\n");
    // A line in two times: sent once it is whole.
    bench.add(LOG, "thr");
    std::thread::sleep(5 * INTERVAL);
    bench.add(LOG, "ee\nfou");
    conn.expect(LOG, "three\n");
    bench.add(LOG, "r\n");
    conn.expect(LOG, "four\n");
    web.stop();
    assert_eq!(client.stop().dropped, 0);
}

#[test]
fn a_first_run_in_the_middle_of_a_line_waits_for_the_next() {
    let bench = Bench::new();
    bench.add(LOG, "the start of");
    let client = bench.client();
    let web = bench.start(&client);
    let mut conn = bench.accept();
    bench.add(LOG, " a line\nwhole\n");
    conn.expect(LOG, "whole\n");
    web.stop();
}

#[test]
fn what_was_written_while_stopped_is_sent_at_the_next_start() {
    let bench = Bench::new();
    let client = bench.client();
    let web = bench.start(&client);
    let mut conn = bench.accept();
    bench.add(LOG, "one\n");
    conn.expect(LOG, "one\n");
    web.stop();
    bench.add(LOG, "two\n");
    let web = bench.start(&client);
    conn.expect(LOG, "two\n");
    web.stop();
}

#[test]
fn what_tw_core_does_not_have_is_sent_again() {
    let bench = Bench::new();
    // A client that never reaches tw-core.
    let away = Client::start(ClientConfig::new(bench.dir.path().join("nobody"))).unwrap();
    let web = bench.start(&away);
    bench.add(LOG, "one\n");
    wait_until("the lines are queued", || away.stats().enqueued == 1);
    web.stop();
    away.stop();

    let client = bench.client();
    let web = bench.start(&client);
    bench.accept().expect(LOG, "one\n");
    web.stop();
}

#[test]
fn a_renamed_log_is_read_to_its_end_and_then_let_go() {
    let bench = Bench::new();
    let client = bench.client();
    // Longer than a busy machine takes between two lines of this test: "four" must come before the end.
    let mut config = bench.config();
    config.linger = Duration::from_secs(2);
    let web = bench.start_with(&client, config);
    let mut conn = bench.accept();
    let mut old = bench.add(LOG, "one\n");
    conn.expect(LOG, "one\n");
    bench.rename(LOG, "/var/log/nginx/access.log.1");
    // The server still writes to the old file.
    old.write_all(b"two\n").unwrap();
    conn.expect(LOG, "two\n");
    bench.add(LOG, "three\n");
    conn.expect(LOG, "three\n");
    old.write_all(b"four\n").unwrap();
    conn.expect(LOG, "four\n");
    let parts = || bench.places()["logs"][LOG].as_array().unwrap().len();
    wait_until("the old file is let go", || parts() == 1);
    bench.add(LOG, "five\n");
    conn.expect(LOG, "five\n");
    web.stop();
}

#[test]
fn a_log_renamed_while_stopped_is_read_in_order() {
    let bench = Bench::new();
    let client = bench.client();
    bench.start(&client).stop();
    bench.add(LOG, "one\n");
    // As on Fedora.
    bench.rename(LOG, "/var/log/nginx/access.log-20261223");
    bench.add(LOG, "two\n");
    let web = bench.start(&client);
    let mut conn = bench.accept();
    conn.expect(LOG, "one\n");
    conn.expect(LOG, "two\n");
    web.stop();

    // The old one is compressed at once: what is new is still read.
    bench.add(LOG, "lost\n");
    fs::remove_file(bench.path("/var/log/nginx/access.log-20261223")).unwrap();
    let kept = bench.path("/elsewhere");
    fs::rename(bench.path(LOG), kept).unwrap();
    bench.add(LOG, "three\n");
    let web = bench.start(&client);
    conn.expect(LOG, "three\n");
    web.stop();
}

#[test]
fn a_log_that_is_emptied_is_read_from_its_start() {
    let bench = Bench::new();
    let client = bench.client();
    let web = bench.start(&client);
    let mut conn = bench.accept();
    bench.add(LOG, "a long line\n");
    conn.expect(LOG, "a long line\n");
    let empty = || File::create(bench.path(LOG)).unwrap();
    empty();
    std::thread::sleep(5 * INTERVAL);
    bench.add(LOG, "one\n");
    conn.expect(LOG, "one\n");
    web.stop();
    // And while it is stopped.
    empty();
    bench.add(LOG, "2\n");
    let web = bench.start(&client);
    conn.expect(LOG, "2\n");
    web.stop();
}

#[test]
fn a_new_log_is_read_whole_and_one_that_is_gone_is_let_go() {
    let bench = Bench::new();
    let client = bench.client();
    let mut config = bench.config();
    config.logs = vec![PathBuf::from("/srv/site.log")];
    let web = bench.start_with(&client, config);
    let mut conn = bench.accept();
    bench.add("/srv/site.log", "mine\n");
    conn.expect("/srv/site.log", "mine\n");
    let new = "/var/log/httpd/site/access_log";
    bench.add(new, "first\n");
    conn.expect(new, "first\n");
    bench.add("/var/log/nginx/error.log", "not this one\n");
    fs::remove_file(bench.path(new)).unwrap();
    // The places are written with a line. On a busy machine, the first ones can come before the log is found to be gone.
    let deadline = Instant::now() + PATIENCE;
    while bench.places()["logs"].get(new).is_some() {
        assert!(Instant::now() < deadline, "it was never let go");
        bench.add(LOG, "one\n");
        conn.expect(LOG, "one\n");
        std::thread::sleep(INTERVAL);
    }
    // Back, it is a new one.
    bench.add(new, "again\n");
    conn.expect(new, "again\n");
    web.stop();
}

#[test]
fn a_link_is_not_followed() {
    let bench = Bench::new();
    bench.add("/etc/shadow", "secret\n");
    let client = bench.client();
    let mut config = bench.config();
    config.logs = vec![PathBuf::from("/srv/linked.log")];
    fs::create_dir_all(bench.path("/srv")).unwrap();
    symlink(bench.path("/etc/shadow"), bench.path("/srv/linked.log")).unwrap();
    let web = bench.start_with(&client, config);
    let mut conn = bench.accept();
    // Nor in place of a log that was read.
    bench.rename(LOG, "/var/log/nginx/access.log.1");
    symlink(bench.path("/etc/shadow"), bench.path(LOG)).unwrap();
    std::thread::sleep(5 * INTERVAL);
    bench.add("/etc/shadow", "more\n");
    // The old file is still the log.
    bench.add("/var/log/nginx/access.log.1", "one\n");
    conn.expect(LOG, "one\n");
    // A pipe does not hold the source either.
    fs::remove_file(bench.path(LOG)).unwrap();
    nix::unistd::mkfifo(&bench.path(LOG), nix::sys::stat::Mode::S_IRUSR).unwrap();
    std::thread::sleep(5 * INTERVAL);
    bench.add("/var/log/nginx/access.log.1", "two\n");
    conn.expect(LOG, "two\n");
    web.stop();
}

#[test]
fn a_flood_is_sent_whole_in_blocks_even_when_tw_core_is_slow() {
    let bench = Bench::new();
    let client = bench.client();
    let web = bench.start(&client);
    let lines: String = (0..60_000)
        .map(|n| format!("{n} {}\n", "x".repeat(n % 200)))
        .collect();
    bench.add(LOG, &lines);
    // More than the queue may hold of it: the source waits.
    std::thread::sleep(Duration::from_millis(200));
    assert!(client.stats().enqueued <= 40);
    let mut conn = bench.accept();
    conn.expect(LOG, &lines);
    web.stop();
    assert_eq!(client.stop().dropped, 0);
}

#[test]
fn a_line_too_long_keeps_its_start() {
    let bench = Bench::new();
    let client = bench.client();
    let web = bench.start(&client);
    let mut conn = bench.accept();
    let long = "a".repeat(200_000);
    bench.add(LOG, format!("short\n{long}\nafter\n"));
    conn.expect(LOG, "short\n");
    conn.expect(LOG, &long[..48 * 1024]);
    conn.expect(LOG, "after\n");
    web.stop();
}

#[test]
fn far_behind_only_the_end_is_read() {
    let bench = Bench::new();
    let client = bench.client();
    bench.start(&client).stop();
    let file = bench.add(LOG, "old\n");
    // 100 MiB of nothing, which takes no place on the disk.
    file.set_len(100 * 1024 * 1024).unwrap();
    bench.add(LOG, "\nlast\n");
    let web = bench.start(&client);
    let mut conn = bench.accept();
    conn.expect(LOG, "last\n");
    web.stop();
}
