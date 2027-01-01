//! tw-sensor's command line: flags only, so the root process parses no file.

#![cfg(unix)] // The command line names the sources of Linux.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::ffi::OsString;
use std::io::BufReader;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use tw_schema::framing;
use tw_sensor::cli::{self, Options, Run};
use tw_sensor::heartbeat::SOURCE;

/// Kills the child when the test ends, so a failed assertion never leaves a sensor running.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn parse(args: &[&str]) -> Result<Run, cli::UsageError> {
    cli::parse(args.iter().map(OsString::from))
}

fn options(run: Run) -> Options {
    match run {
        Run::Sensor(options) => options,
        other => panic!("expected options, got {other:?}"),
    }
}

#[test]
fn no_flags_means_the_defaults() {
    let options = options(parse(&[]).unwrap());
    assert_eq!(
        options.socket,
        PathBuf::from("/run/tracewarden/sensor.sock")
    );
    assert_eq!(options.heartbeat, Duration::from_secs(5));
    // Not inside /var/lib/tracewarden, which the unprivileged tw-core owns.
    assert_eq!(
        options.state_dir,
        PathBuf::from("/var/lib/tracewarden-sensor")
    );
    assert!(options.journald && options.files && options.web);
    assert!(options.web_logs.is_empty());
}

#[test]
fn every_flag_is_read() {
    let args = [
        "--socket",
        "/tmp/tw.sock",
        "--heartbeat-secs",
        "2",
        "--state-dir",
        "/tmp/state",
    ];
    let read = options(parse(&args).unwrap());
    assert_eq!(read.socket, PathBuf::from("/tmp/tw.sock"));
    assert_eq!(read.heartbeat, Duration::from_secs(2));
    assert_eq!(read.state_dir, PathBuf::from("/tmp/state"));
    let read = options(parse(&["--no-journald"]).unwrap());
    assert_eq!((read.journald, read.files), (false, true));
    let read = options(parse(&["--no-files"]).unwrap());
    assert_eq!((read.journald, read.files), (true, false));
    assert!(!options(parse(&["--no-web"]).unwrap()).web);
    let all = options(parse(&[]).unwrap());
    assert!(all.secrets && all.writes && all.capture && all.exec && all.ports && all.privileged);
    assert!(!options(parse(&["--no-privileged"]).unwrap()).privileged);
    assert!(all.extensions && all.firewall);
    assert!(!options(parse(&["--no-extensions"]).unwrap()).extensions);
    assert!(!options(parse(&["--no-firewall"]).unwrap()).firewall);
    assert!(all.detour && !options(parse(&["--no-detour"]).unwrap()).detour);
    assert!(all.work && !options(parse(&["--no-work"]).unwrap()).work);
    assert!(all.packages && !options(parse(&["--no-packages"]).unwrap()).packages);
    assert!(all.skills && !options(parse(&["--no-skills"]).unwrap()).skills);
    assert!(!options(parse(&["--no-ports"]).unwrap()).ports);
    assert!(!options(parse(&["--no-capture"]).unwrap()).capture);
    assert!(!options(parse(&["--no-exec"]).unwrap()).exec);
    assert!(!options(parse(&["--no-secrets"]).unwrap()).secrets);
    assert!(!options(parse(&["--no-writes"]).unwrap()).writes);
    let read = options(parse(&["--web-log", "/a", "--web-log", "/b"]).unwrap());
    assert_eq!(read.web_logs, [PathBuf::from("/a"), PathBuf::from("/b")]);
    for bad in [
        &["--web-log", "a"][..],
        &["--web-log"],
        &["--web-log", "/a", "--no-web"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn help_and_version() {
    for flag in ["--help", "-h"] {
        assert_eq!(parse(&[flag]).unwrap(), Run::Help);
    }
    for flag in ["--version", "-V"] {
        assert_eq!(parse(&[flag]).unwrap(), Run::Version);
    }
}

#[test]
fn mistakes_are_errors() {
    for args in [
        &["--sockett", "/x"][..],
        &["--socket"],
        &["--socket", "relative.sock"],
        &["--state-dir"],
        &["--state-dir", "relative"],
        &["--state-dir", "/"],
        &["--heartbeat-secs", "0"],
        &["--heartbeat-secs", "-1"],
        &["--heartbeat-secs", "soon"],
        &["--heartbeat-secs", "3601"],
        &["extra"],
    ] {
        assert!(parse(args).is_err(), "{args:?}");
    }
}

#[test]
fn errors_never_echo_control_characters() {
    let error = parse(&["--\u{1b}[31m\nfake"]).unwrap_err().to_string();
    assert!(!error.chars().any(char::is_control), "{error:?}");
}

#[test]
fn the_binary_exits_2_on_a_usage_error_and_0_on_help() {
    let bin = env!("CARGO_BIN_EXE_tw-sensor");
    let status = |args: &[&str]| {
        Command::new(bin)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .code()
    };
    assert_eq!(status(&["--help"]), Some(0));
    assert_eq!(status(&["--version"]), Some(0));
    assert_eq!(status(&["--bogus"]), Some(2));
}

#[test]
fn the_binary_sends_heartbeats_and_stops_cleanly_on_sigterm() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sensor.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let mut child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_tw-sensor"))
            .args(["--socket", path.to_str().unwrap(), "--heartbeat-secs", "1"])
            .args([
                "--no-journald",
                "--no-files",
                "--no-secrets",
                "--no-writes",
                "--no-capture",
                "--no-exec",
                "--no-ports",
                "--no-privileged",
                "--no-extensions",
                "--no-firewall",
                "--no-detour",
                "--no-work",
                "--no-skills",
                "--no-packages",
                "--no-web",
            ])
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let child_pid = child.0.id();

    let (stream, _) = listener.accept().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut reader = BufReader::new(stream);
    framing::read_preamble(&mut reader).unwrap();
    let event = framing::read_frame(&mut reader).unwrap().unwrap();
    assert_eq!(event.source.as_str(), SOURCE);
    assert_eq!(event.actor().unwrap().pid, child_pid);

    kill(
        Pid::from_raw(i32::try_from(child_pid).unwrap()),
        Signal::SIGTERM,
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "tw-sensor did not stop on SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success(), "{status}");
}

#[test]
fn the_binary_refuses_to_start_when_it_cannot_remember_where_it_got_to() {
    let dir = tempfile::tempdir().unwrap();
    // Not a directory.
    let state = dir.path().join("state");
    std::fs::write(&state, "").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_tw-sensor"))
        .arg("--socket")
        .arg(dir.path().join("sensor.sock"))
        .arg("--state-dir")
        .arg(&state)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("is not safe to keep state in"), "{stderr}");
}
