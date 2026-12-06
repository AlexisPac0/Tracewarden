//! The tw-core binary: command line, start-up, and a clean stop on SIGTERM with a journal that
//! verifies.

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
    KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_tw-core"))
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )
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

fn write_config(dir: &Path, socket: &Path, journal: &Path) -> PathBuf {
    let path = dir.join("config.toml");
    fs::write(
        &path,
        format!(
            "[sensor]\nsocket = {:?}\nallowed_uid = {}\n\n[journal]\ndir = {:?}\n",
            socket.to_str().unwrap(),
            nix::unistd::getuid().as_raw(),
            journal.to_str().unwrap(),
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
    let config = write_config(dir.path(), &socket, &journal_dir);
    let mut daemon = tw_core(&["--config", config.to_str().unwrap()]);
    wait_until("the socket", || socket.exists());

    let client = Client::start(ClientConfig::new(socket.clone())).unwrap();
    let beating = Heartbeat::for_this_process()
        .unwrap()
        .spawn(client.sender(), Duration::from_millis(20))
        .unwrap();
    wait_until("a few heartbeats", || client.stats().sent >= 5);
    beating.stop();
    client.stop();

    kill(
        Pid::from_raw(i32::try_from(daemon.0.id()).unwrap()),
        Signal::SIGTERM,
    )
    .unwrap();
    let status = wait_exit(&mut daemon);
    assert!(status.success(), "{status}");
    assert!(!socket.exists(), "the socket is removed on shutdown");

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
