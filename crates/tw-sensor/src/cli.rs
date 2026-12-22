//! Command line of `tw-sensor`: flags only, so the root process parses no file (ADR 0009).

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use crate::journald::DEFAULT_STATE_DIR;

/// Default socket, where `tw-core` listens by default.
pub const DEFAULT_SOCKET: &str = "/run/tracewarden/sensor.sock";

/// Default interval between heartbeats, in seconds.
pub const DEFAULT_HEARTBEAT_SECS: u64 = 5;

/// Longest interval between heartbeats accepted, in seconds.
pub const MAX_HEARTBEAT_SECS: u64 = 3600;

/// Help text.
pub const USAGE: &str = "\
Usage: tw-sensor [--socket PATH] [--state-dir PATH | --no-journald] [--heartbeat-secs N]

Collects events and sends them to tw-core over a Unix socket.

Options:
  --socket PATH        socket tw-core listens on (default /run/tracewarden/sensor.sock)
  --state-dir PATH     where to remember how far the system journal was read, a directory only
                       this user can change (default /var/lib/tracewarden-sensor)
  --no-journald        do not read the system journal: logins are not watched
  --heartbeat-secs N   seconds between heartbeat events, 1 to 3600 (default 5)
  -h, --help           show this help
  -V, --version        show the version";

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Run {
    /// Run the sensor.
    Sensor(Options),
    /// Print the help.
    Help,
    /// Print the version.
    Version,
}

/// Settings of a sensor run.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Options {
    /// The socket `tw-core` listens on; an absolute path.
    pub socket: PathBuf,
    /// Where the journald source keeps its cursor, an absolute path; `None` to run without it.
    pub state_dir: Option<PathBuf>,
    /// Interval between heartbeats.
    pub heartbeat: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            socket: PathBuf::from(DEFAULT_SOCKET),
            state_dir: Some(PathBuf::from(DEFAULT_STATE_DIR)),
            heartbeat: Duration::from_secs(DEFAULT_HEARTBEAT_SECS),
        }
    }
}

/// A command line that cannot be understood. The message quotes the offending argument with
/// every control character escaped.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct UsageError(String);

/// Parses the arguments, without the program name.
///
/// # Errors
///
/// An unknown flag, a missing or invalid value, or a positional argument.
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Run, UsageError> {
    let mut options = Options::default();
    let mut state_dir = None;
    let mut no_journald = false;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(Run::Help),
            Some("-V" | "--version") => return Ok(Run::Version),
            Some("--socket") => {
                options.socket = absolute_path(&mut args, "--socket", "a file")?;
            }
            Some("--state-dir") => {
                state_dir = Some(absolute_path(&mut args, "--state-dir", "a directory")?);
            }
            Some("--no-journald") => no_journald = true,
            Some("--heartbeat-secs") => {
                let raw = value(&mut args, "--heartbeat-secs")?;
                let secs = raw
                    .to_str()
                    .and_then(|text| text.parse::<u64>().ok())
                    .filter(|secs| (1..=MAX_HEARTBEAT_SECS).contains(secs))
                    .ok_or_else(|| {
                        UsageError(format!(
                            "--heartbeat-secs takes a whole number from 1 to {MAX_HEARTBEAT_SECS}, \
                             not {}",
                            quoted(&raw)
                        ))
                    })?;
                options.heartbeat = Duration::from_secs(secs);
            }
            _ => return Err(UsageError(format!("unexpected argument {}", quoted(&arg)))),
        }
    }
    match (state_dir, no_journald) {
        (Some(_), true) => {
            return Err(UsageError(
                "--state-dir and --no-journald cannot go together".to_owned(),
            ));
        }
        (Some(dir), false) => options.state_dir = Some(dir),
        (None, true) => options.state_dir = None,
        (None, false) => {}
    }
    Ok(Run::Sensor(options))
}

fn absolute_path(
    args: &mut impl Iterator<Item = OsString>,
    flag: &str,
    what: &str,
) -> Result<PathBuf, UsageError> {
    let path = PathBuf::from(value(args, flag)?);
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(UsageError(format!(
            "{flag} must be an absolute path to {what}"
        )));
    }
    Ok(path)
}

fn value(args: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<OsString, UsageError> {
    args.next()
        .ok_or_else(|| UsageError(format!("{flag} needs a value")))
}

/// The argument in quotes, with control characters escaped by `Debug`.
fn quoted(arg: &OsString) -> String {
    format!("{:?}", arg.to_string_lossy())
}
