//! The tw-core binary: command line, start-up, and a clean stop on SIGTERM with a journal that
//! verifies.

#![cfg(unix)] // Stopped by a signal, which Windows does not have.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use tw_core::cli::{self, Run};
use tw_core::journal::{self, Entry, Verification};
use tw_sensor::client::{Client, ClientConfig};
use tw_sensor::heartbeat::Heartbeat;

const PATIENCE: Duration = Duration::from_secs(10);

fn parse(args: &[&str]) -> Result<Run, cli::UsageError> {
    cli::parse(args.iter().map(OsString::from))
}

#[test]
fn the_command_line_takes_a_config_path() {
    assert_eq!(
        parse(&[]).unwrap(),
        Run::Daemon {
            config: PathBuf::from("/etc/tracewarden/config.toml")
        }
    );
    assert_eq!(
        parse(&["--config", "/tmp/tw.toml"]).unwrap(),
        Run::Daemon {
            config: PathBuf::from("/tmp/tw.toml")
        }
    );
    assert_eq!(parse(&["-h"]).unwrap(), Run::Help);
    assert_eq!(parse(&["--version"]).unwrap(), Run::Version);
    for args in [&["--config"][..], &["--conf", "/x"], &["extra"]] {
        assert!(parse(args).is_err(), "{args:?}");
    }
    let error = parse(&["--\u{1b}]0;x\u{7}"]).unwrap_err().to_string();
    assert!(!error.chars().any(char::is_control), "{error:?}");
}

/// Kills the child when the test ends, so a failed assertion never leaves a daemon running.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn tw_core(args: &[&str]) -> KillOnDrop {
    tw_core_logging_to(args, Stdio::null())
}

fn tw_core_logging_to(args: &[&str], log: impl Into<Stdio>) -> KillOnDrop {
    KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_tw-core"))
            .args(args)
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap(),
    )
}

fn stop(daemon: &mut KillOnDrop) -> ExitStatus {
    kill(
        Pid::from_raw(i32::try_from(daemon.0.id()).unwrap()),
        Signal::SIGTERM,
    )
    .unwrap();
    wait_exit(daemon)
}

fn wait_exit(child: &mut KillOnDrop) -> ExitStatus {
    let deadline = Instant::now() + PATIENCE;
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            return status;
        }
        assert!(Instant::now() < deadline, "tw-core did not exit");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Our primary group's name, which we can give the API socket without root.
fn my_group() -> String {
    nix::unistd::Group::from_gid(nix::unistd::getegid())
        .unwrap()
        .expect("the test user's primary group has a name")
        .name
}

/// A configuration with every path under `dir`; the API socket is `api.sock` next to `socket`.
fn write_config(dir: &Path, socket: &Path, journal: &Path, api_group: &str) -> PathBuf {
    let path = dir.join("config.toml");
    fs::write(
        &path,
        format!(
            "[sensor]\nsocket = {:?}\nallowed_uid = {}\n\n[journal]\ndir = {:?}\n\n\
             [api]\nsocket = {:?}\ngroup = {:?}\n",
            socket.to_str().unwrap(),
            nix::unistd::getuid().as_raw(),
            journal.to_str().unwrap(),
            socket.with_file_name("api.sock").to_str().unwrap(),
            api_group,
        ),
    )
    .unwrap();
    path
}

#[test]
fn usage_and_configuration_errors_exit_non_zero() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(wait_exit(&mut tw_core(&["--bogus"])).code(), Some(2));
    assert_eq!(wait_exit(&mut tw_core(&["--help"])).code(), Some(0));
    let bad = dir.path().join("bad.toml");
    fs::write(&bad, "[sensor]\nallowed_ui = 0\n").unwrap();
    assert_eq!(
        wait_exit(&mut tw_core(&["--config", bad.to_str().unwrap()])).code(),
        Some(1)
    );
}

#[test]
fn the_daemon_journals_events_and_stops_cleanly_on_sigterm() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("run").join("sensor.sock");
    let journal_dir = dir.path().join("journal");
    let config = write_config(dir.path(), &socket, &journal_dir, &my_group());
    let mut daemon = tw_core(&["--config", config.to_str().unwrap()]);
    wait_until("the socket", || socket.exists());
    wait_until("the API socket", || {
        socket.with_file_name("api.sock").exists()
    });

    let client = Client::start(ClientConfig::new(socket.clone())).unwrap();
    let beating = Heartbeat::for_this_process()
        .unwrap()
        .spawn(client.sender(), Duration::from_millis(20))
        .unwrap();
    wait_until("a few heartbeats", || client.stats().sent >= 5);
    beating.stop();
    client.stop();

    let status = stop(&mut daemon);
    assert!(status.success(), "{status}");
    assert!(!socket.exists(), "the socket is removed on shutdown");
    assert!(!socket.with_file_name("api.sock").exists());

    assert!(matches!(
        journal::verify(&journal_dir).unwrap(),
        Verification::Intact(_)
    ));
    let events = journal::read(&journal_dir)
        .unwrap()
        .filter(|entry| matches!(entry, Ok(Entry::Event { .. })))
        .count();
    assert!(events >= 1, "no event reached the journal");
}

#[test]
fn a_missing_api_group_is_an_error_in_the_log_not_a_failed_start() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("run").join("sensor.sock");
    let config = write_config(
        dir.path(),
        &socket,
        &dir.path().join("journal"),
        "tw-test-no-such-group",
    );
    let log_path = dir.path().join("tw-core.log");
    let log = fs::File::create(&log_path).unwrap();
    let mut daemon = tw_core_logging_to(&["--config", config.to_str().unwrap()], log);
    let marker = tw_api::disabled_marker(&socket.with_file_name("api.sock"));
    wait_until("the reason file", || marker.exists());
    assert!(socket.exists(), "the sensor socket is served");
    assert!(
        daemon.0.try_wait().unwrap().is_none(),
        "tw-core keeps running"
    );

    let status = stop(&mut daemon);
    assert!(status.success(), "{status}");
    let log = fs::read_to_string(&log_path).unwrap();
    let line = log
        .lines()
        .find(|line| line.contains("local API disabled"))
        .unwrap_or_else(|| panic!("no error line in:\n{log}"));
    assert!(line.contains("ERROR"), "{line}");
    assert!(line.contains("tw-test-no-such-group"), "{line}");
    assert!(!marker.exists(), "the reason is removed on shutdown");
}
