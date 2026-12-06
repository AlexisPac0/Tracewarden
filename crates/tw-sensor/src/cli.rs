//! Command line of `tw-sensor`: flags only, so the root process parses no file (ADR 0009).

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

/// Default socket, where `tw-core` listens by default.
pub const DEFAULT_SOCKET: &str = "/run/tracewarden/sensor.sock";

/// Default interval between heartbeats, in seconds.
pub const DEFAULT_HEARTBEAT_SECS: u64 = 5;

/// Longest interval between heartbeats accepted, in seconds.
pub const MAX_HEARTBEAT_SECS: u64 = 3600;

/// Help text.
pub const USAGE: &str = "\
Usage: tw-sensor [--socket PATH] [--heartbeat-secs N]

Collects events and sends them to tw-core over a Unix socket.

Options:
  --socket PATH        socket tw-core listens on (default /run/tracewarden/sensor.sock)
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
    /// Interval between heartbeats.
    pub heartbeat: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            socket: PathBuf::from(DEFAULT_SOCKET),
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
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(Run::Help),
            Some("-V" | "--version") => return Ok(Run::Version),
            Some("--socket") => {
                let path = PathBuf::from(value(&mut args, "--socket")?);
                if !path.is_absolute() || path.file_name().is_none() {
                    return Err(UsageError(
                        "--socket must be an absolute path to a file".to_owned(),
                    ));
                }
                options.socket = path;
            }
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
    Ok(Run::Sensor(options))
}

fn value(args: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<OsString, UsageError> {
    args.next()
        .ok_or_else(|| UsageError(format!("{flag} needs a value")))
}

/// The argument in quotes, with control characters escaped by `Debug`.
fn quoted(arg: &OsString) -> String {
    format!("{:?}", arg.to_string_lossy())
}
